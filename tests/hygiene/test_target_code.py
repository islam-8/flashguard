"""Hygiene of the target code, and proof that the checker is able to fail.

scripts/check_target_code.py decides whether the bootloader is freestanding, allocation-free, stateless
and small.  A checker that cannot fail proves nothing, so every rule is also run against a private copy
of the sources into which exactly one violation has been injected.
"""
from __future__ import annotations

import pathlib
import re
import shutil
import subprocess
import sys
from typing import List

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = pathlib.Path("scripts") / "check_target_code.py"
SKIPPED = 77  # exit status of the checker when no cross compiler is available
CODE_BUDGET = 24 * 1024


def run_checker(root: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-I", str(root / SCRIPT), *args], capture_output=True, text=True, timeout=600
    )


@pytest.fixture(scope="module")
def full_run() -> subprocess.CompletedProcess:
    """Every check on the real tree (skips when the machine cannot cross-compile)."""
    r = run_checker(ROOT)
    if r.returncode == SKIPPED:
        pytest.skip("no clang with the ARM and RISC-V backends: " + r.stdout.strip().splitlines()[-2])
    return r


@pytest.fixture
def tree(tmp_path: pathlib.Path) -> pathlib.Path:
    """A private copy of everything the checker reads, safe to damage."""
    for part in ("src", "include", "cross", "scripts"):
        shutil.copytree(ROOT / part, tmp_path / part, ignore=shutil.ignore_patterns("__pycache__"))
    return tmp_path


def inject(tree: pathlib.Path, relpath: str, text: str) -> None:
    with open(tree / relpath, "a", encoding="utf-8") as f:
        f.write(text)


def table_total(output: str, column: str) -> int:
    lines = output.splitlines()
    header = next(line for line in lines if line.startswith("code + constants"))
    index = header.split()[3:].index(column)
    total = next(line for line in lines if line.startswith("total"))
    return int(total.split()[1:][index])


# ---- the real tree passes ------------------------------------------------------------------------------


@pytest.mark.req("REQ-POR-001")
def test_sources_are_freestanding_c():
    r = run_checker(ROOT, "--source-only")
    assert r.returncode == 0, r.stdout + r.stderr
    assert re.search(r"\[source scan\]\s+\d+ files: clean", r.stdout)
    assert re.search(r"\[headers\]\s+\d+ headers compile alone and twice: ok", r.stdout)


@pytest.mark.req("REQ-POR-002")
def test_builds_freestanding_for_every_target(full_run):
    assert full_run.returncode == 0, full_run.stdout + full_run.stderr
    assert "-ffreestanding -Os -Werror: ok" in full_run.stdout
    for target in ("cortex-m0+", "cortex-m3", "cortex-m4", "cortex-m33", "rv32imc"):
        assert f"compiler runtime helpers referenced on {target}:" in full_run.stdout


@pytest.mark.req("REQ-POR-003")
def test_no_writable_statics_and_no_signing_code(full_run):
    # both are failures of the cross-build audit, so a clean run proves them; the size table shows
    # that every module was audited
    assert full_run.returncode == 0, full_run.stdout + full_run.stderr
    for module in ("fg_ed25519.c", "fg_sha256.c", "fg_sha512.c", "fg_cmac.c", "fg_isotp.c", "fg_uds.c",
                   "fg_bl.c", "fg_boot.c", "fg_image.c", "fg_meta.c", "fg_prog.c", "fg_sa.c"):
        assert module in full_run.stdout
    assert "fg_ed25519_sign.c" not in full_run.stdout  # the signing half is never built for a target


@pytest.mark.req("REQ-POR-004")
def test_code_fits_the_budget(full_run):
    assert full_run.returncode == 0, full_run.stdout + full_run.stderr
    total = table_total(full_run.stdout, "cortex-m3")
    assert 8 * 1024 < total <= CODE_BUDGET  # a total of a few bytes would mean the audit saw nothing


# ---- the checker fails when it should ------------------------------------------------------------------


SOURCE_VIOLATIONS = [
    pytest.param("src/boot/fg_sa.c", "\nvoid *fg_leak(void);\nvoid *fg_leak(void) { return malloc(4); }\n",
                 "forbidden identifier 'malloc'", id="malloc"),
    pytest.param("src/boot/fg_sa.c", "\nsize_t fg_n(const char *s);\nsize_t fg_n(const char *s) { return strlen(s); }\n",
                 "forbidden identifier 'strlen'", id="strlen"),
    pytest.param("src/boot/fg_meta.c", "\n#include <stdio.h>\n",
                 "system header <stdio.h>", id="stdio-header"),
    pytest.param("src/boot/fg_boot.c", "\nstatic const double k_half = 0.5;\n",
                 "floating-point literal", id="float"),
    pytest.param("include/fg/fg_hal.h", "\n#define FG_NOW() time(0)\n",
                 "forbidden identifier 'time'", id="macro-in-header"),
]


@pytest.mark.req("REQ-POR-001")
@pytest.mark.parametrize("relpath, text, message", SOURCE_VIOLATIONS)
def test_source_scan_rejects(tree, relpath, text, message):
    inject(tree, relpath, text)
    r = run_checker(tree, "--source-only")
    assert r.returncode == 1, r.stdout
    assert message in r.stdout


@pytest.mark.req("REQ-POR-001")
def test_source_scan_ignores_comments_and_strings(tree):
    inject(tree, "src/boot/fg_sa.c",
           '\n/* malloc(4), printf("x"), 1.5 and <stdio.h> only appear in this comment */\n'
           '// strlen, abort, double\n'
           'const char *const fg_note = "free(p); printf(1.5); double";\n'
           "const char fg_quote = '\"';\n")
    r = run_checker(tree, "--source-only")
    assert r.returncode == 0, r.stdout


@pytest.mark.req("REQ-POR-001")
def test_header_check_rejects_a_header_that_is_not_self_contained(tree):
    (tree / "include/fg/fg_broken.h").write_text(
        "#ifndef FG_BROKEN_H\n#define FG_BROKEN_H\nuint32_t fg_broken(void);\n#endif\n")
    r = run_checker(tree, "--source-only")
    assert r.returncode == 1, r.stdout
    assert "fg_broken.h is not self-contained" in r.stdout


@pytest.mark.req("REQ-POR-001")
def test_header_check_rejects_a_header_without_include_guard(tree):
    (tree / "include/fg/fg_unguarded.h").write_text("struct fg_unguarded { int a; };\n")
    r = run_checker(tree, "--source-only")
    assert r.returncode == 1, r.stdout
    assert "fg_unguarded.h is not self-contained or lacks an include guard" in r.stdout


LINK_VIOLATIONS = [
    pytest.param(
        "src/crypto/fg_crc32.c",
        "\nuint32_t fg_dbg(void);\nstatic uint8_t g_dbg[4];\nuint32_t fg_dbg(void) { g_dbg[0]++; return g_dbg[0]; }\n",
        "bytes of writable static storage", id="writable-static"),
    pytest.param(
        "src/proto/fg_uds.c",
        "\nint foo_ext(void);\nint bar_ext(void);\nint bar_ext(void) { return foo_ext(); }\n",
        "undefined symbols beyond the libc memory functions", id="stray-call"),
    pytest.param(
        "src/boot/fg_image.c",
        "\nvoid fg_ed25519_pubkey(uint8_t pk[FG_ED25519_PK_LEN], const uint8_t seed[FG_ED25519_SEED_LEN])\n"
        "{\n    pk[0] = seed[0];\n}\n",
        "signing code is part of the target image", id="signing-code"),
]


@pytest.mark.req("REQ-POR-002", "REQ-POR-003")
@pytest.mark.parametrize("relpath, text, message", LINK_VIOLATIONS)
def test_object_audit_rejects(tree, full_run, relpath, text, message):
    inject(tree, relpath, text)
    r = run_checker(tree)
    assert r.returncode == 1, r.stdout
    assert message in r.stdout


@pytest.mark.req("REQ-POR-002")
def test_cross_build_rejects_a_warning(tree, full_run):
    inject(tree, "src/crypto/fg_crc32.c", "\nstatic int fg_unused_helper(void) { return 1; }\n")
    r = run_checker(tree)
    assert r.returncode == 1, r.stdout
    assert "does not build freestanding" in r.stdout


@pytest.mark.req("REQ-POR-004")
def test_budget_is_enforced(full_run):
    r = run_checker(ROOT, "--code-budget", "1000")
    assert r.returncode == 1, r.stdout
    assert "over the 1000 byte budget" in r.stdout
