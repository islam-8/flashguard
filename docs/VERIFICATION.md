# Verification report

This page states what was checked, how, and with what result; it also says plainly what was **not**
checked. Every number comes from a run on the tree in this repository (Linux, gcc 13.3 and clang 18.1.3,
CMake 3.28, Ninja 1.11, Python 3.13, two CPU cores) and every command that produced one is in
[section 9](#9-reproducing-every-number). The requirements being verified are in
[REQUIREMENTS.md](REQUIREMENTS.md); the requirement-to-test matrix is in [TRACEABILITY.md](TRACEABILITY.md).

## 1. Results at a glance

| Gate | Result |
|---|---|
| C suites (14 executables) | **154 cases, 172,635 assertions, 0 failures** with gcc and clang, Debug and Release, all four combinations, 0 compiler warnings under `-Wall -Wextra -Wpedantic -Wshadow ... -Werror` |
| Python suites | **273 tests, 0 failures** (17 hygiene, 185 cross-check, 71 system), 180 s; the complete `ctest` run and the demonstration also pass with Python 3.12.3, the interpreter of Ubuntu 24.04, in a virtual environment built from `requirements.txt` |
| Power-loss campaign, single fault | **204 cut points** (every persistent operation of an update x every tear variant): 167 recovered to the old software, 37 completed the new one, **0 bricked, 0 starts of unverified software**, 204 of 204 accepted a full re-flash |
| Power-loss campaign, double fault | 17 first cuts, **108 second cuts** inside the recovery: all recovered and re-flashed |
| Power-loss campaign, retry | 11 interrupted updates retried with the power cut again at **325 points**: all re-flashed |
| Mutation testing | **21 of 21** deliberately injected defects in the security-relevant code are caught by the C suites |
| Sanitizers | AddressSanitizer + UndefinedBehaviorSanitizer: all 14 C suites clean. Valgrind (memcheck, full leak check): 10 suites clean |
| Coverage of `src/` by the C suites | **97.7 % lines** (1780 of 1822), **99.3 % functions**, **90.5 % branches** |
| Static analysis | clang-tidy (`clang-analyzer`, `bugprone`, `cert`, `misc`, `performance`, `portability`), warnings as errors: **0 findings** |
| Target-code rules | freestanding, allocation-free, I/O-free, no writable statics: checked by source scan and by 65 cross-compilations (Cortex-M0+/M3/M4/M33, RV32IMC); **20,829 bytes** of code and constants on Cortex-M3 against a 24,576-byte budget; 0 bytes of `.data` and `.bss` |
| Differential testing | crypto against OpenSSL, `hashlib`, `zlib`; image builder byte-for-byte; 286 images given the same verdict by the C verifier and an independent Python implementation |
| Traceability | 77 requirements, each with at least one test; 217 tagged tests, each naming defined requirements |
| End-to-end demonstration | `scripts/demo.sh`: 40 checked steps, about 10 s |

## 2. Strategy

The guarantees of the design (authenticity, freshness, atomicity, recoverability, access control) are
written down as numbered requirements, and each one is attacked at the cheapest level that can falsify it.
The nets are layered so that a defect has to slip through several unrelated ones:

1. **Compiler**: C11, `-Werror` with a strict warning set, on two compilers.
2. **Static analysis**: clang-tidy with warnings as errors; a checker that enforces the portability rules
   of the target code (no heap, no I/O, no floating point, no writable statics, only five standard headers).
3. **Unit tests** of every module in isolation: codecs, transport, UDS core, image verification, boot
   control block, flash and bus models.
4. **Integration tests on a deterministic lock-step world**: tester and ECU share one virtual clock, so a
   test is exactly reproducible and a campaign can afford hundreds of power cuts per run. A safety oracle
   inside the simulator records every hand-over to an image and checks that it was verified, and a contract
   checker in the flash model counts every violation of NOR rules (a word programmed twice, a write outside
   the page, a write into the protected region); every test asserts that both stay silent.
5. **Differential tests** against independent implementations (OpenSSL via `cryptography`, `hashlib`,
   `zlib`, and a second implementation of the image format written from the specification).
6. **System tests** in real time: the production bootloader runs as `fg_ecu_sim` and is driven over a bus
   by `python-can`, `can-isotp` and `udsoncan`, which share no code and no author with it.
7. **Dynamic analysis**: AddressSanitizer, UndefinedBehaviorSanitizer and Valgrind.
8. **Mutation testing**: tests that cannot fail prove nothing, so the security-relevant checks are removed
   one at a time and the suite must notice.
9. **Traceability**: a script fails when a requirement has no test or a test names an unknown requirement.

## 3. Test inventory

### 3.1 C suites (`ctest -LE python`)

| Executable | Level | Cases | Assertions | Subject |
|---|---|---:|---:|---|
| `test_bcb_codec` | unit | 7 | 548 | Boot control block record codec, CRC, field layout, damaged records |
| `test_boot_cuts` | unit | 5 | 15,284 | Boot manager and boot control block under a power cut at every persistent operation, single and double |
| `test_boot_manager` | unit | 15 | 217 | Boot decision, trial boots, rollback, fuse reconciliation |
| `test_image` | unit | 19 | 485 | Header parsing and the verification chain: one case per verdict, cheapest check first, no side effects |
| `test_isotp_rx` | unit | 12 | 142 | ISO-TP receiver: reassembly, flow control, timeouts, malformed frames |
| `test_isotp_tx` | unit | 13 | 111,227 | ISO-TP transmitter, including a loop-back sweep over message lengths and flow-control parameters |
| `test_meta_log` | unit | 13 | 13,394 | Append-only log: record choice, rollover, torn writes |
| `test_sim_can` | unit | 8 | 2,056 | Virtual CAN bus: timing, arbitration, error injection, log format |
| `test_sim_flash` | unit | 12 | 13,656 | NOR flash and OTP fuse model: program and erase rules, tear variants, thermometer code |
| `test_uds_core` | unit | 11 | 250 | Sessions, S3, negative-response order, response pending, functional addressing |
| `test_bl_security` | integration | 8 | 558 | SecurityAccess: attempt counter persistence, lock-out, seed life, key checks |
| `test_bl_update_rules` | integration | 12 | 621 | Download procedure, fingerprint rule, target selection table, suppressed responses |
| `test_flash_flow` | integration | 16 | 230 | Complete updates in both slots, seven kinds of refused image, crash-looping, hanging and never-confirming images, recovery of an ECU without software |
| `test_update_power_loss` | integration | 3 | 13,967 | The three power-loss campaigns of section 4 |
| **total** | | **154** | **172,635** | |

### 3.2 Python suites (`ctest -L python`)

| File | Tests | Subject |
|---|---:|---|
| `tests/hygiene/test_target_code.py` | 17 | The target-code checker passes on the real tree and **fails** when exactly one violation is injected into a private copy (malloc, `strlen`, stdio, float, writable static, stray external call, signing symbol, a warning, a blown size budget, a header that is not self-contained) |
| `tests/crosscheck/test_crypto_crosscheck.py` | 138 | SHA-256, SHA-512, CRC-32, AES-128-CMAC and Ed25519 against OpenSSL-backed references: published vectors, random inputs with fixed seeds, message lengths around the block boundaries, per-bit damage to signatures, non-canonical `S` (`S + L`, `S = L`, all ones), a public key that is not on the curve |
| `tests/crosscheck/test_image_crosscheck.py` | 47 | `fg_imgtool` (C) and `fgimage.py` (Python on OpenSSL) build byte-identical images (9 cases) and give the same verdict for 36 hand-built damaged or foreign images and for 250 randomly damaged ones |
| `tests/system/test_ota_update.py` | 8 | A complete update with an independent tester and image builder, in real time |
| `tests/system/test_ota_refusals.py` | 10 | Eight kinds of refused image (forged signature, tampered header, tampered payload, other hardware, unknown key, security version beyond the fuse range, bytes behind the image, image cut short), the fuse rule against an older security version, and an unconfirmed update that must never overwrite the only confirmed image; the running software, slot states and fuses stay as they were |
| `tests/system/test_power_loss_system.py` | 21 | A sample of the cut points of section 4 repeated against the real-time ECU |
| `tests/system/test_security_access.py` | 3 | SecurityAccess with a key computed by OpenSSL; lock-out on the wall clock and across a power cycle |
| `tests/system/test_trial_boot.py` | 5 | Crashing, hanging and never-confirming updates are rolled back by the ECU itself; an image that confirms in time survives power cycles; a power cut before confirmation costs one trial boot |
| `tests/system/test_interop.py` | 6 | The ECU's CAN, ISO-TP and UDS behaviour as seen by three independent libraries |
| `tests/system/test_gateway_control.py` | 5 | The simulator's control channel: power, status, operation log, fault injection |
| `tests/system/test_cli.py` | 13 | `fg_flash.py` as a user runs it: exit statuses, one-line errors, JSON output, injected power cut |
| **total** | **273** | |

## 4. Power-loss campaigns

A bootloader fails in the field at the moment the supply fails, and that moment is not under the tester's
control. The campaign therefore does not sample cut points; it enumerates them.

**Method.** A fault-free update of a 2,128-byte image (128-byte header plus 2,000 bytes of payload) is run
once with the operation log switched on. Every erase, program and fuse burn that reaches the flash model
or the OTP model is numbered. The update performs **20** of them:

| Phase | Operations |
|---|---|
| SecurityAccess | 2 boot control block records (attempt counter up, then cleared) |
| Erase routine | 1 record (target slot `WRITING`), 4 sector erases |
| Transfer | 9 page programs (eight of 256 bytes, one of 80 bytes) |
| Verify and commit | 1 record (`PENDING`, active, 3 trial boots) |
| First boot | 1 record (trial counter 3 to 2) |
| Confirmation | 1 record (`CONFIRMED`), 1 fuse burn |

For **every** operation and **every tear variant** of it, the whole update is repeated from the start
with the supply cut at exactly that point; the ECU is powered up again, left to settle, and judged.

| Operation | Tear variants | What the flash looks like after the cut |
|---|---:|---|
| Sector erase | 7 | nothing erased, a quarter, half, three quarters, all of it, every byte random, half erased and the rest random |
| Program of up to 8 words (a 64-byte record has 8) | 2n + 1 (17) | the first k words complete (k = 0 to n), or k words complete and the next one torn: a pseudo-random subset of the bits it should have cleared |
| Longer program (a 256-byte page) | 8 | 0, 1, n/2, n-1 or n words complete; or a torn word after 0, n/2 or n-1 complete ones |
| Fuse burn | 2 | not burnt, burnt |

That gives **204 single-fault cut points** (4 x 7 for erases, 6 x 17 for records, 9 x 8 for pages,
1 x 2 for the fuse). After each of them the ECU must

* never have executed a single instruction of unverified software (the safety oracle),
* never have programmed a flash word twice, written outside its rules or burnt a fuse out of order
  (the contract checker),
* run an application: the **old** one, or, once the commit record is durable, the **new** one,
* have fuses that match the confirmed software and never run ahead of the log,
* accept a complete new update afterwards and end up running it.

**Result** (`build/test_update_power_loss`, 21 s):

```text
# power-loss campaign: 20 persistent operations per update (4 erase, 15 program, 1 fuse burn)
# power-loss campaign: 204 cut points (every operation x every tear variant)
# power-loss campaign: 167 recovered to the old software, 37 completed the new one, 0 bricked, 0 unverified starts
# power-loss campaign: 204 of 204 recovered ECUs accepted a full re-flash
ok 1 - test_an_update_survives_a_power_cut_at_every_operation_and_tear_variant [REQ-PWR-003 REQ-UPD-005 REQ-SEC-004] (3853 assertions)
# double-fault campaign: 17 first cuts, 108 second cuts during recovery (0 old, 108 new), all recovered and re-flashed
ok 2 - test_a_second_power_cut_during_recovery_is_survived_as_well [REQ-PWR-004 REQ-PWR-003] (2148 assertions)
# retry campaign: 11 interrupted updates, each retried with the power cut again at 325 points in total (ended on v1: 194, v2: 78, v3: 53), all re-flashed
ok 3 - test_an_interrupted_update_can_be_retried_and_the_retry_can_be_interrupted [REQ-PWR-004 REQ-PWR-003] (7966 assertions)
# update_power_loss: 3 run, 0 failed, 13967 assertions
```

The split between 167 and 37 is not an accident of the model; it follows from where the commit record sits.
`FG_CAMPAIGN_CSV` writes one line per cut point, and grouped by operation (numbered from 0) they read:

| Operations | What they are | Tear variants each | Outcome after recovery |
|---|---|---:|---|
| 0, 1 | the two SecurityAccess attempt records (counter written before the key check, cleared after it) | 17 | old software (34 cuts) |
| 2 | the record that takes the target slot out of service (`WRITING`) | 17 | old software (17 cuts) |
| 3 to 6 | the four sector erases of the target slot | 7 | old software (28 cuts) |
| 7 to 15 | the nine page programs of the image | 8 | old software (72 cuts) |
| 16 | the **commit record** (`PENDING`, active, trial boots 3) | 17 | old software in 16 variants; **new** software in the one variant in which all eight words landed |
| 17 | the record of the first trial boot | 17 | new software (17 cuts) |
| 18 | the confirmation record (`CONFIRMED`) | 17 | new software (17 cuts) |
| 19 | the anti-rollback fuse burn | 2 | new software (2 cuts) |

That is 167 old (34 + 17 + 28 + 72 + 16) and 37 new (1 + 17 + 17 + 2), and every one of the 204 ECUs accepted a
complete re-flash. A record is 8 programmed words, so it has 17 tear variants (the first k words complete, with
or without a torn word after them); an erase has 7, a longer program 8, a fuse 2.

The **double-fault** campaign takes every 12th first cut point, lets the ECU start its recovery, and cuts the
supply again at every persistent operation the recovery performs. The **retry** campaign interrupts an
update, then runs a second one over the wreckage and cuts that one as well. Environment variables
(`FG_CAMPAIGN_PAYLOAD`, `FG_CAMPAIGN_REFLASH`, `FG_CAMPAIGN_DOUBLE`, `FG_CAMPAIGN_CSV`) change the payload
size, thin the re-flash step, change the double-fault stride and write one CSV line per cut point.
The unit suite `test_boot_cuts` repeats the exercise at the level of the boot manager alone, and
`test_power_loss_system.py` repeats a sample of it against the real-time ECU and the independent tester.

## 5. Differential testing

* **Crypto.** `tests/crosscheck/fg_crypto_cli.c` exposes the primitives on the command line; the Python suite
  compares them with OpenSSL-backed references: SHA-256 and SHA-512 over message lengths around the block
  boundaries plus the NIST known answers, CRC-32 against `zlib`, AES-128-CMAC against the RFC 4493 vectors
  and against OpenSSL, Ed25519 key generation and signing bit-exact against OpenSSL (the host-side signer),
  the RFC 8032 test vector, and verification of OpenSSL signatures. Rejection is tested as carefully as
  acceptance: a sample of single-bit flips in a signature, `S + L` (malleability), `S = L`, a scalar of all
  ones, a public key that is not on the curve, and a valid signature under the wrong key.
* **Image format.** The format is specified in [PROTOCOLS.md](PROTOCOLS.md). `tools/fgimage.py` implements it
  independently (Python on OpenSSL). The two builders must produce identical bytes (Ed25519 is
  deterministic, so one wrong bit anywhere shows), and the C verification chain and the Python
  implementation must give the same verdict for 36 hand-built images (one per rule and boundary, plus pairs
  of simultaneous faults that pin down the order of the checks, such as "signature before rollback" and
  "revocation before signature") and for 250 randomly damaged ones.

## 6. Mutation testing

`scripts/mutation_check.py` copies the tree to a scratch directory and applies, one at a time, 21 edits that
each remove or weaken one safety or security property. For each mutant the project is rebuilt and the C
suites run; a mutant **survives** if everything still passes, which would mean a hole in the tests. First
the script checks that every mutation site still exists in the sources and that the unmutated tree passes.

| Mutant | Defect injected | Caught by |
|---|---|---|
| M01 | the target slot is not taken out of service before it is erased | `test_flash_flow`, `test_bl_update_rules` |
| M02 | an update overwrites the running, confirmed image | `test_flash_flow`, `test_bl_update_rules`, `test_update_power_loss` |
| M03 | the commit record is written even when the image fails verification | `test_flash_flow`, `test_bl_update_rules` |
| M04 | bytes appended behind a signed image are accepted | `test_flash_flow` |
| M05 | erase is allowed without a tester fingerprint | `test_bl_update_rules` |
| M06 | the anti-rollback check is removed | `test_image`, `test_boot_manager`, `test_flash_flow` |
| M07 | the hardware binding of images is removed | `test_image`, `test_flash_flow` |
| M08 | the image signature is not enforced | `test_image`, `test_flash_flow` |
| M09 | the payload hash is not enforced | `test_image`, `test_boot_manager`, `test_boot_cuts`, `test_flash_flow` |
| M10 | revoked signing keys are still trusted | `test_image` |
| M11 | images with a security version the fuses cannot record are accepted | `test_image` |
| M12 | an image on trial is never rolled back | `test_boot_manager`, `test_flash_flow` |
| M13 | the anti-rollback fuses are burnt before the confirmation is logged | `test_boot_cuts` |
| M14 | the boot control block rollover erases the sector that holds the newest record | `test_meta_log`, `test_boot_cuts` |
| M15 | boot control block records are accepted without a valid CRC | `test_bcb_codec`, `test_meta_log` |
| M16 | the SecurityAccess attempt counter is never written to flash | `test_bl_security` |
| M17 | no delay after the permitted number of wrong keys | `test_bl_security` |
| M18 | any key unlocks the bootloader | `test_bl_security` |
| M19 | a seed can be answered more than once | `test_bl_security` |
| M20 | the ECU resets before its response has left the CAN controller | `test_flash_flow`, `test_bl_security`, `test_bl_update_rules`, `test_update_power_loss` |
| M21 | a repeated programming-session request no longer restarts the procedure | `test_bl_update_rules` |

**Result: 21 of 21 mutants killed** (350 s on the finished tree, after the last source and test change).
The mutation score says how well the tests notice these 21 defects; it is not a proof that no other
defect exists.

## 7. Coverage

Coverage is measured on the production sources (`src/`) while the 14 C suites run on a `-O0` build with gcov
instrumentation (`-DFG_COVERAGE=ON`):

| File | Lines | Covered | |
|---|---:|---:|---:|
| `src/boot/fg_bl.c` | 275 | 267 | 97 % |
| `src/boot/fg_boot.c` | 77 | 76 | 98 % |
| `src/boot/fg_image.c` | 73 | 72 | 98 % |
| `src/boot/fg_meta.c` | 100 | 99 | 99 % |
| `src/boot/fg_prog.c` | 180 | 166 | 92 % |
| `src/boot/fg_sa.c` | 71 | 66 | 93 % |
| `src/crypto/fg_cmac.c` | 92 | 92 | 100 % |
| `src/crypto/fg_crc32.c` | 15 | 15 | 100 % |
| `src/crypto/fg_ed25519.c` | 239 | 236 | 98 % |
| `src/crypto/fg_ed25519_sign.c` (host only) | 35 | 35 | 100 % |
| `src/crypto/fg_sha256.c` | 68 | 68 | 100 % |
| `src/crypto/fg_sha512.c` | 74 | 71 | 95 % |
| `src/proto/fg_isotp.c` | 277 | 272 | 98 % |
| `src/proto/fg_uds.c` | 246 | 245 | 99 % |
| **total** | **1822** | **1780** | **97.7 %** |

Functions: 151 of 152 (99.3 %). Branches: 802 of 886 (90.5 %). The CI job fails below 95 % of lines, 85 % of
branches and 98 % of functions.

The 42 lines the C suites do not reach fall into four groups. None is hidden: each is listed here.

| Group | Lines | Why they are not reached by the C suites |
|---|---:|---|
| Failure returns for errors that the platform reports (flash read, program or erase failure; a blank check that fails after an erase) | 15 | The flash model returns an error only for a contract violation, which every test asserts never happens; driver-level I/O errors are **not injected** (see section 10) |
| SecurityAccess defences | 5 | A lock-out seen while a seed is outstanding (a seed dies the moment a lock-out starts, so the protocol cannot reach it), the attempt counter saturating at 255, the attempt record or the HSM failing |
| Crypto corners | 6 | Exercised by the Python cross-check through `fg_crypto_cli` (a scalar `S = L`, a public key off the curve, hashing more than one block in one call), which is not part of the coverage run |
| Corners of the main loop and the transport | 16 | A bootloader that cannot read its boot control block at start-up, the deadline computation outside diagnostic mode, the bootloader's transport-error counter, a response while the transport is still busy, a defensive refusal that the UDS busy rule makes unreachable, a default branch of a state switch |

The Ed25519 field multiplication executes more than 2^31 times in the test run, which overflows the 32-bit
sanity check of `gcov` (GCC bug 68080) and makes `gcovr` discard the line as "suspicious"; the commands in
section 9 raise the threshold so that the counters are used as they are.

## 8. Static analysis, portability and footprint

**Compiler warnings.** `-std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Wmissing-prototypes
-Wcast-align -Wpointer-arith -Wundef -Wformat=2 -Werror`; gcc and clang, Debug and Release: no warnings.

**clang-tidy** (18.1.3) with `clang-analyzer-*`, `bugprone-*`, `cert-*`, `misc-*`, `performance-*` and
`portability-*`, `WarningsAsErrors: '*'` (profile and the three justified exclusions in `.clang-tidy`),
over `src/`, `sim/` and `tools/`: **0 findings**.

**Target-code rules** (`scripts/check_target_code.py --require-cross`, 2 s):

```text
[source scan]   30 files: clean
[headers]       16 headers compile alone and twice: ok
[cross builds]  13 sources x 5 targets, -ffreestanding -Os -Werror: ok
```

The source scan allows only `<stdint.h> <stddef.h> <stdbool.h> <string.h> <limits.h>` and rejects the
allocation functions, stdio, `exit`/`abort`/`assert`, `rand`, `time`, `getenv`, `system`, `setjmp`, signals,
`errno`, the string functions that depend on a terminator, `float` and `double`. The cross builds compile every
target source freestanding for five architectures, then a small ELF reader audits the objects: the only
undefined symbols may be `memcpy`, `memmove`, `memset`, `memcmp` and the compiler's own arithmetic helpers, no
signing symbol may be present, and `.data` plus `.bss` must be empty. The hygiene suite proves that each rule
can fail by injecting exactly one violation into a private copy of the sources.

| Code and constants in bytes (`-Os`) | Cortex-M0+ | Cortex-M3 | Cortex-M4 | Cortex-M33 | RV32IMC |
|---|---:|---:|---:|---:|---:|
| Ed25519 verification | 4,338 | 4,478 | 4,462 | 4,462 | 5,032 |
| SHA-512 | 2,134 | 2,244 | 2,244 | 2,244 | 2,478 |
| SHA-256 | 1,134 | 1,140 | 1,140 | 1,140 | 1,394 |
| AES-128-CMAC and CRC-32 | 1,252 | 1,326 | 1,326 | 1,326 | 1,510 |
| ISO-TP and UDS core | 4,620 | 4,380 | 4,384 | 4,384 | 4,908 |
| Bootloader, boot manager, programming engine, SecurityAccess, image and log | 7,155 | 7,261 | 7,263 | 7,263 | 8,443 |
| **total** | **20,633** | **20,829** | **20,819** | **20,819** | **23,765** |

The whole bootloader state (`fg_bl_t`) is 1,912 bytes of RAM on Cortex-M3. The deepest call chain during
image verification (`fg_img_verify`, `fg_ed25519_verify`, point addition) needs about 4.2 KiB of stack by
GCC's `-fstack-usage` on the host build; a port should reserve 6 KiB. The Cortex-M0+ objects reference the
compiler-runtime helpers `__aeabi_llsr`, `__aeabi_lmul`, `__aeabi_memcpy4`, `__aeabi_uidiv` and
`__aeabi_uidivmod`; the others reference only `__aeabi_memcpy4`, and RV32IMC nothing beyond `mem*`.

## 9. Reproducing every number

```bash
# build and the 17 ctest tests (14 C executables, 3 Python suites): about 3 minutes
cmake -S . -B build -G Ninja && cmake --build build
ctest --test-dir build --output-on-failure -j2
python3 -m pytest tests -q                       # the 273 Python tests directly, 180 s
build/test_update_power_loss                     # the campaigns of section 4, 21 s

# compiler matrix (all four combinations were run)
cmake -S . -B build-clang-dbg -G Ninja -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_COMPILER=clang -DFG_PYTHON_TESTS=OFF
cmake --build build-clang-dbg && ctest --test-dir build-clang-dbg -j2

# sanitizers (about 2 minutes)
cmake -S . -B build-san -G Ninja -DCMAKE_BUILD_TYPE=Debug -DFG_SANITIZE=ON -DFG_PYTHON_TESTS=OFF
cmake --build build-san
ASAN_OPTIONS=detect_leaks=1:abort_on_error=0:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
  ctest --test-dir build-san --output-on-failure -j2

# valgrind on a subset (the campaign suites are too slow under it)
for t in test_bcb_codec test_isotp_rx test_isotp_tx test_uds_core test_meta_log test_sim_flash \
         test_sim_can test_image test_bl_security test_flash_flow; do
  valgrind -q --error-exitcode=9 --leak-check=full --show-leak-kinds=all --errors-for-leak-kinds=all build/$t >/dev/null
done

# coverage
cmake -S . -B build-cov -G Ninja -DCMAKE_BUILD_TYPE=Debug -DFG_COVERAGE=ON -DFG_PYTHON_TESTS=OFF
cmake --build build-cov && ctest --test-dir build-cov -j2
gcovr -r . --object-directory build-cov --filter 'src/' --gcov-suspicious-hits-threshold 1000000000000 --print-summary --txt

# mutation testing (6 minutes), static analysis, target-code rules, traceability, demonstration
python3 scripts/mutation_check.py
clang-tidy -p build --quiet src/*/*.c sim/*.c tools/*.c
python3 scripts/check_target_code.py --require-cross --markdown
python3 scripts/check_traceability.py --check
scripts/demo.sh
```

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs the same commands on every push and pull
request: the compiler matrix, the sanitizers, coverage with thresholds, the Python suites, clang-tidy and the
target-code checks, traceability and the demonstration; the mutation job runs weekly and on demand.

## 10. What is not verified

A verification report that lists only successes is advertising. The limits of this one:

* **No hardware.** Flash, OTP fuses, HSM, TRNG, CAN controller and clock are models. The tear variants of
  section 4 are a deliberate and documented abstraction of what a power cut does to NOR cells (an erase
  that stops anywhere, a program word with an arbitrary subset of its bits cleared); real parts also have
  behaviours that are not modelled: cells that read unstably for some time after an interrupted erase,
  program disturb, retention, and brown-out supply glitches that do not cut cleanly. `fg_hal_t` is the
  contract a port has to prove equivalent.
* **Platform errors are not injected.** A flash read, program or erase that fails without a power cut, and a
  failing HSM, are not simulated; the failure-return paths in section 7 are reviewed, not exercised.
* **Timing and resources on a target.** The C suites run on a virtual clock and the system tests on the wall
  clock with generous margins. There is no worst-case execution time analysis and no stack measurement on a
  target; the 4.2 KiB figure is a static compiler estimate on the host build. The system tests are
  real-time: they were run on otherwise idle cores and may need a retry on a heavily loaded machine.
* **Side channels and physical attacks.** Power analysis, fault injection by glitching and cache or timing
  attacks are out of scope. The SecurityAccess key comparison is written in constant-time style; the compiled
  code is not verified to keep that property.
* **No formal proof.** Mutation testing shows that these 21 defects are noticed, not that no other defect
  exists. The campaigns cover every operation of an update of one image size with the tear variants listed
  in section 4, one and two faults, not every reachable flash state.
* **Out of scope by design.** The root of trust below the bootloader, the update of the bootloader itself,
  encryption of images, authentication of CAN frames, and the vehicle-level policies of UN R156 (battery
  state, driver consent, update campaigns) are not implemented here.
* **Conformance.** No ISO 14229 or ISO 15765 conformance test tool and no OEM test specification was run.
  Interoperability is shown with three independent open-source libraries. The identifiers, the SecurityAccess
  algorithm and the image format are this project's own.
* **No independent review.** The code and the tests were written and checked by the same author.
