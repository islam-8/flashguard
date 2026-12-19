#!/usr/bin/env python3
"""Target-code hygiene: what would run on the ECU must be freestanding, allocation-free and I/O-free.

    scripts/check_target_code.py                 every check (needs clang with the ARM and RISC-V backends)
    scripts/check_target_code.py --source-only   the source scan and header self-containment only
    scripts/check_target_code.py --require-cross fail instead of skipping when no cross compiler works
    scripts/check_target_code.py --markdown      also print the size table as Markdown
    scripts/check_target_code.py --code-budget N override the 24 KiB code budget (bytes, Cortex-M3 build)

The target code is src/crypto, src/proto and src/boot plus include/fg (the simulator, the tools and the
tests are host code and are not held to this).  Four independent checks:

1. Source scan, comments and string literals removed first:
   * only <stdint.h> <stddef.h> <stdbool.h> <string.h> <limits.h> and project headers are included;
   * no dynamic allocation, stdio, process control, clock, randomness, setjmp, errno or string-length
     style libc calls, and no floating point;
   * src/crypto/fg_ed25519_sign.c (the signing half, host tools only) is scanned but never built for a target.
2. Header self-containment: every include/fg/*.h compiles on its own.
3. Freestanding cross builds: every target source is compiled with clang for Cortex-M0+, M3, M4, M33 and
   RV32IMC, -ffreestanding -Os, the project warning set and -Werror, against a <string.h> that declares
   memcpy, memmove, memset and memcmp and nothing else (cross/freestanding/string.h).
4. Link-level audit of those objects, read with a small ELF parser (no binutils needed):
   * the only undefined symbols are memcpy, memmove, memset, memcmp and the compiler's own arithmetic and
     aligned-copy helpers (ARM RTABI / libgcc), which are listed per target;
   * no signing symbol is defined and no writable static storage exists: .data and .bss are empty, so every
     piece of state lives in a caller-owned context and the code is reentrant;
   * the code size is reported per module and bounded: crypto + proto + boot must leave room for the board
     support code inside the 32 KiB bootloader region of the memory map (see CODE_BUDGET).

Exit status: 0 all checks passed, 1 a check failed, 77 the cross checks were skipped because no usable
cross compiler exists (ctest reports that as "skipped"; --require-cross turns it into a failure).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

ROOT = pathlib.Path(__file__).resolve().parent.parent
TARGET_DIRS = ("src/crypto", "src/proto", "src/boot")
HEADER_DIR = "include/fg"
HOST_ONLY_SOURCES = {"src/crypto/fg_ed25519_sign.c"}
ALLOWED_SYSTEM_INCLUDES = {"stdint.h", "stddef.h", "stdbool.h", "string.h", "limits.h"}
ALLOWED_UNDEFINED = {"memcpy", "memmove", "memset", "memcmp"}
# Helpers the compiler itself may call: the ARM run-time ABI (aligned memory primitives; integer arithmetic the
# core lacks, such as divide and 64-bit multiply on Cortex-M0+) and their libgcc / compiler-rt equivalents.  They
# ship with every bare-metal toolchain and are not libc.
COMPILER_RUNTIME = {
    "__aeabi_memcpy", "__aeabi_memcpy4", "__aeabi_memcpy8", "__aeabi_memmove", "__aeabi_memmove4",
    "__aeabi_memmove8", "__aeabi_memset", "__aeabi_memset4", "__aeabi_memset8", "__aeabi_memclr",
    "__aeabi_memclr4", "__aeabi_memclr8", "__aeabi_uidiv", "__aeabi_uidivmod", "__aeabi_idiv",
    "__aeabi_idivmod", "__aeabi_lmul", "__aeabi_llsl", "__aeabi_llsr", "__aeabi_lasr", "__aeabi_uldivmod",
    "__aeabi_ldivmod", "__muldi3", "__udivdi3", "__umoddi3", "__divdi3", "__moddi3", "__ashldi3", "__lshrdi3",
    "__ashrdi3", "__mulsi3", "__udivsi3", "__umodsi3", "__divsi3", "__modsi3",
}
SIGNING_SYMBOLS = {"fg_ed25519_sign", "fg_ed25519_pubkey"}
SKIP_EXIT = 77

# The bootloader region is flash 0x08000000..0x08008000 (docs/ARCHITECTURE.md).  The portable core (crypto,
# ISO-TP, UDS, boot logic) may use at most this much of it, which leaves the rest for the vector table, clock
# and CAN driver, flash driver and the HAL glue of a real board.
BOOTLOADER_REGION = 32 * 1024
CODE_BUDGET = 24 * 1024

FORBIDDEN_IDENTIFIERS = {
    # allocation
    "malloc", "calloc", "realloc", "free", "strdup", "strndup", "alloca", "aligned_alloc", "posix_memalign",
    # stdio
    "printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf", "vsnprintf", "puts", "fputs", "putchar",
    "fopen", "fclose", "fread", "fwrite", "fflush", "perror", "scanf", "sscanf", "stdin", "stdout", "stderr",
    # process control, time, randomness, environment, non-local jumps
    "exit", "_Exit", "abort", "atexit", "assert", "rand", "srand", "random", "time", "clock", "gettimeofday",
    "clock_gettime", "getenv", "system", "setjmp", "longjmp", "signal", "raise", "errno",
    # unbounded or length-by-terminator string handling: the target code works on counted buffers only
    "strlen", "strcmp", "strncmp", "strcpy", "strncpy", "strcat", "strncat", "strtok", "strchr", "strstr",
    # floating point
    "float", "double",
}
FLOAT_LITERAL = re.compile(r"(?<![\w.])\d+\.\d*(?:[eE][+-]?\d+)?[fFlL]?(?![\w.])")
IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
INCLUDE = re.compile(r"^\s*#\s*include\s*([<\"])([^>\"]+)[>\"]", re.MULTILINE)

COMMON_FLAGS = [
    "-std=c11", "-Os", "-ffreestanding", "-fno-stack-protector", "-fno-unwind-tables",
    "-fno-asynchronous-unwind-tables", "-ffunction-sections", "-fdata-sections", "-fno-pic",
    "-U_FORTIFY_SOURCE",
    "-Wall", "-Wextra", "-Wpedantic", "-Wshadow", "-Wstrict-prototypes", "-Wmissing-prototypes",
    "-Wcast-align", "-Wpointer-arith", "-Wundef", "-Wformat=2", "-Wno-unused-parameter", "-Werror",
]
TARGETS: Dict[str, List[str]] = {
    "cortex-m0+": ["--target=thumbv6m-none-eabi", "-mcpu=cortex-m0plus"],
    "cortex-m3": ["--target=thumbv7m-none-eabi", "-mcpu=cortex-m3"],
    "cortex-m4": ["--target=thumbv7em-none-eabi", "-mcpu=cortex-m4"],
    "cortex-m33": ["--target=thumbv8m.main-none-eabi", "-mcpu=cortex-m33"],
    "rv32imc": ["--target=riscv32-unknown-elf", "-march=rv32imc", "-mabi=ilp32"],
}
BUDGET_TARGET = "cortex-m3"


# ---- source scan ---------------------------------------------------------------------------------------


def strip_comments_and_strings(text: str) -> str:
    """Blank out comments, string literals and character constants, keeping newlines and #include lines."""
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append("".join("\n" if ch == "\n" else " " for ch in text[i:end]))
            i = end
        elif c == "/" and nxt == "/":
            end = text.find("\n", i)
            end = n if end < 0 else end
            out.append(" " * (end - i))
            i = end
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            j = min(j + 1, n)
            # an #include "file" keeps its text; everything else becomes blank
            line_start = text.rfind("\n", 0, i) + 1
            if c == '"' and re.match(r"\s*#\s*include\s*$", text[line_start:i]):
                out.append(text[i:j])
            else:
                out.append(c + " " * (j - i - 2) + c if j - i >= 2 else c)
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def source_files() -> List[pathlib.Path]:
    files: List[pathlib.Path] = []
    for d in TARGET_DIRS:
        files.extend(sorted((ROOT / d).glob("*.c")))
    files.extend(sorted((ROOT / HEADER_DIR).glob("*.h")))
    return files


def scan_source(path: pathlib.Path) -> List[str]:
    rel = path.relative_to(ROOT)
    clean = strip_comments_and_strings(path.read_text())
    problems: List[str] = []
    for m in INCLUDE.finditer(clean):
        kind, name = m.group(1), m.group(2)
        if kind == "<" and name not in ALLOWED_SYSTEM_INCLUDES:
            line = clean.count("\n", 0, m.start()) + 1
            problems.append(f"{rel}:{line}: system header <{name}> is not part of the freestanding contract")
    for lineno, line in enumerate(clean.splitlines(), start=1):
        if INCLUDE.match(line):
            continue  # include lines were checked above; macros and everything else are scanned
        for ident in IDENTIFIER.findall(line):
            if ident in FORBIDDEN_IDENTIFIERS:
                problems.append(f"{rel}:{lineno}: forbidden identifier '{ident}'")
        if FLOAT_LITERAL.search(line):
            problems.append(f"{rel}:{lineno}: floating-point literal")
    return problems


def check_sources() -> List[str]:
    problems: List[str] = []
    files = source_files()
    for path in files:
        problems.extend(scan_source(path))
    print(f"[source scan]   {len(files)} files: " + ("clean" if not problems else f"{len(problems)} problem(s)"))
    return problems


# ---- header self-containment ---------------------------------------------------------------------------


def check_headers(cc: str) -> List[str]:
    problems: List[str] = []
    headers = sorted((ROOT / HEADER_DIR).glob("*.h"))
    with tempfile.TemporaryDirectory(prefix="fg_hdr_") as tmp:
        for h in headers:
            tu = pathlib.Path(tmp) / f"{h.stem}.c"
            tu.write_text(f'#include "fg/{h.name}"\n#include "fg/{h.name}"\n')
            cmd = [cc, "-std=c11", "-fsyntax-only", "-Wall", "-Wextra", "-Wpedantic", "-Werror", "-I",
                   str(ROOT / "include"), str(tu)]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode != 0:
                problems.append(f"{HEADER_DIR}/{h.name} is not self-contained or lacks an include guard:\n"
                                + r.stderr.strip())
    print(f"[headers]       {len(headers)} headers compile alone and twice: "
          + ("ok" if not problems else f"{len(problems)} problem(s)"))
    return problems


# ---- ELF reading ---------------------------------------------------------------------------------------


@dataclass
class ObjectInfo:
    text: int = 0
    rodata: int = 0
    data: int = 0
    bss: int = 0
    defined: Set[str] = field(default_factory=set)
    undefined: Set[str] = field(default_factory=set)


SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 0x1, 0x2, 0x4
SHT_SYMTAB, SHT_NOBITS = 2, 8
STT_SECTION, STT_FILE = 3, 4


def _cstr(blob: bytes, off: int) -> str:
    end = blob.find(b"\0", off)
    return blob[off:end if end >= 0 else len(blob)].decode("ascii", "replace")


def read_elf(path: pathlib.Path) -> ObjectInfo:
    """Section sizes and global symbols of a little-endian ELF32 or ELF64 relocatable object."""
    d = path.read_bytes()
    if d[:4] != b"\x7fELF" or d[5] != 1:
        raise ValueError(f"{path.name}: not a little-endian ELF file")
    is64 = d[4] == 2
    if is64:
        (_, _, _, _, _, shoff, _, _, _, _, shentsize, shnum, _) = struct.unpack_from("<HHIQQQIHHHHHH", d, 16)
    else:
        (_, _, _, _, _, shoff, _, _, _, _, shentsize, shnum, _) = struct.unpack_from("<HHIIIIIHHHHHH", d, 16)
    sections = []
    for i in range(shnum):
        off = shoff + i * shentsize
        if is64:
            _, typ, flags, _, offset, size, link, _, _, entsize = struct.unpack_from("<IIQQQQIIQQ", d, off)
        else:
            _, typ, flags, _, offset, size, link, _, _, entsize = struct.unpack_from("<IIIIIIIIII", d, off)
        sections.append((typ, flags, offset, size, link, entsize))
    info = ObjectInfo()
    for typ, flags, _, size, _, _ in sections:
        if not flags & SHF_ALLOC or size == 0:
            continue
        if flags & SHF_EXECINSTR:
            info.text += size
        elif typ == SHT_NOBITS:
            info.bss += size
        elif flags & SHF_WRITE:
            info.data += size
        else:
            info.rodata += size
    for typ, _, offset, size, link, entsize in sections:
        if typ != SHT_SYMTAB:
            continue
        str_offset = sections[link][2]
        for k in range(1, size // entsize):
            if is64:
                name, sinfo, _, shndx, _, _ = struct.unpack_from("<IBBHQQ", d, offset + k * entsize)
            else:
                name, _, _, sinfo, _, shndx = struct.unpack_from("<IIIBBH", d, offset + k * entsize)
            if sinfo & 0xF in (STT_SECTION, STT_FILE) or name == 0:
                continue
            sym = _cstr(d, str_offset + name)
            if shndx == 0:
                info.undefined.add(sym)
            elif sinfo >> 4 in (1, 2):  # global or weak
                info.defined.add(sym)
    return info


# ---- freestanding cross builds -------------------------------------------------------------------------


def find_cross_compiler(cc: str) -> Tuple[Optional[str], str]:
    path = shutil.which(cc)
    if path is None:
        return None, f"compiler '{cc}' not found"
    try:
        r = subprocess.run([path, "--print-targets"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"'{cc} --print-targets' failed: {exc}"
    backends = {line.split("-")[0].strip() for line in r.stdout.splitlines() if "-" in line}
    if r.returncode != 0 or not {"arm", "thumb", "riscv32"} <= backends:
        return None, f"'{cc}' lacks the ARM/Thumb/RISC-V backends"
    return path, ""


def target_sources() -> List[pathlib.Path]:
    out: List[pathlib.Path] = []
    for d in TARGET_DIRS:
        for p in sorted((ROOT / d).glob("*.c")):
            if str(p.relative_to(ROOT)) not in HOST_ONLY_SOURCES:
                out.append(p)
    return out


def compile_one(cc: str, flags: List[str], src: pathlib.Path, obj: pathlib.Path) -> Tuple[pathlib.Path, str]:
    cmd = [cc, *flags, *COMMON_FLAGS, "-I", str(ROOT / "include"), "-isystem",
           str(ROOT / "cross" / "freestanding"), "-c", str(src), "-o", str(obj)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    return obj, (r.stderr.strip() if r.returncode != 0 else "")


def check_cross(cc_path: str, markdown: bool, code_budget: int) -> List[str]:
    problems: List[str] = []
    sources = target_sources()
    sizes: Dict[str, Dict[str, ObjectInfo]] = {}  # target -> module/file -> info
    helpers: Dict[str, Set[str]] = {}
    with tempfile.TemporaryDirectory(prefix="fg_cross_") as tmp:
        jobs = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 2) as pool:
            for tname, flags in TARGETS.items():
                for src in sources:
                    obj = pathlib.Path(tmp) / f"{tname}-{src.stem}.o"
                    jobs.append((tname, src, pool.submit(compile_one, cc_path, flags, src, obj)))
            for tname, src, fut in jobs:
                obj, err = fut.result()
                if err:
                    problems.append(f"{tname}: {src.relative_to(ROOT)} does not build freestanding:\n{err}")
                    continue
                sizes.setdefault(tname, {})[str(src.relative_to(ROOT))] = read_elf(obj)

    for tname in TARGETS:
        objs = sizes.get(tname, {})
        if len(objs) != len(sources):
            continue  # compile errors were already reported
        defined: Set[str] = set().union(*(o.defined for o in objs.values()))
        undefined: Set[str] = set().union(*(o.undefined for o in objs.values())) - defined
        helpers[tname] = undefined & COMPILER_RUNTIME
        extra = undefined - ALLOWED_UNDEFINED - COMPILER_RUNTIME
        if extra:
            problems.append(f"{tname}: undefined symbols beyond the libc memory functions and the compiler "
                            f"runtime: {sorted(extra)}")
        leaked = defined & SIGNING_SYMBOLS
        if leaked:
            problems.append(f"{tname}: signing code is part of the target image: {sorted(leaked)}")
        writable = sum(o.data + o.bss for o in objs.values())
        if writable:
            offenders = sorted(f for f, o in objs.items() if o.data + o.bss)
            problems.append(f"{tname}: {writable} bytes of writable static storage in {offenders}")
    print(f"[cross builds]  {len(sources)} sources x {len(TARGETS)} targets, -ffreestanding -Os -Werror: "
          + ("ok" if not problems else f"{len(problems)} problem(s)"))

    if sizes.get(BUDGET_TARGET) and len(sizes[BUDGET_TARGET]) == len(sources):
        total = sum(o.text + o.rodata for o in sizes[BUDGET_TARGET].values())
        if total > code_budget:
            problems.append(f"{BUDGET_TARGET}: code + constants are {total} bytes, over the {code_budget} byte "
                            f"budget ({BOOTLOADER_REGION} byte bootloader region minus board support)")
    print_sizes(sizes, markdown)
    for tname in TARGETS:
        if tname in helpers:
            needed = ", ".join(sorted(helpers[tname])) or "none"
            print(f"compiler runtime helpers referenced on {tname}: {needed}")
    print()
    return problems


def print_sizes(sizes: Dict[str, Dict[str, ObjectInfo]], markdown: bool) -> None:
    names = [t for t in TARGETS if t in sizes and sizes[t]]
    if not names:
        return
    total_row = {t: sum(o.text + o.rodata for o in sizes[t].values()) for t in names}
    modules = sorted({f for t in names for f in sizes[t]})
    print()
    if markdown:
        print("| source | " + " | ".join(names) + " |")
        print("|---|" + "---:|" * len(names))
        for f in modules:
            cells = [str(sizes[t][f].text + sizes[t][f].rodata) if f in sizes[t] else "-" for t in names]
            print(f"| `{f}` | " + " | ".join(cells) + " |")
        print("| **total** | " + " | ".join(f"**{total_row[t]}**" for t in names) + " |")
    else:
        width = max(len(f) for f in modules)
        print(f"{'code + constants, bytes':<{width}}  " + "  ".join(f"{t:>10}" for t in names))
        for f in modules:
            cells = [str(sizes[t][f].text + sizes[t][f].rodata) if f in sizes[t] else "-" for t in names]
            print(f"{f:<{width}}  " + "  ".join(f"{c:>10}" for c in cells))
        print(f"{'total':<{width}}  " + "  ".join(f"{total_row[t]:>10}" for t in names))
    print()


# ---- main ----------------------------------------------------------------------------------------------


def main() -> int:
    ap = argparse.ArgumentParser(description="Freestanding / allocation-free / I/O-free checks of the target code")
    ap.add_argument("--cc", default="clang", help="compiler for the header and cross checks (default: clang)")
    ap.add_argument("--source-only", action="store_true", help="only the source scan and the header check")
    ap.add_argument("--require-cross", action="store_true", help="fail instead of skipping without a cross compiler")
    ap.add_argument("--markdown", action="store_true", help="print the size table in Markdown")
    ap.add_argument("--code-budget", type=int, default=CODE_BUDGET, metavar="BYTES",
                    help=f"largest allowed code + constants on {BUDGET_TARGET} (default: {CODE_BUDGET})")
    args = ap.parse_args()

    problems = check_sources()
    host_cc = shutil.which(args.cc) or shutil.which("cc") or shutil.which("gcc")
    if host_cc is None:
        problems.append("no C compiler found for the header check")
    else:
        problems.extend(check_headers(host_cc))

    skipped = False
    if not args.source_only:
        cross_cc, why = find_cross_compiler(args.cc)
        if cross_cc is None:
            print(f"[cross builds]  skipped: {why}")
            skipped = True
        else:
            problems.extend(check_cross(cross_cc, args.markdown, args.code_budget))

    if problems:
        print("\nFAILED:")
        for p in problems:
            print(" - " + p.replace("\n", "\n   "))
        return 1
    if skipped:
        if args.require_cross:
            print("\nFAILED: the cross builds were required but no usable cross compiler exists")
            return 1
        print("\nOK (cross builds skipped)")
        return SKIP_EXIT
    if args.source_only:
        print("OK: the target sources use only the freestanding subset of C and their headers are self-contained")
    else:
        print("OK: the target code is freestanding, allocation-free, I/O-free, stateless and within its code budget")
    return 0


if __name__ == "__main__":
    sys.exit(main())
