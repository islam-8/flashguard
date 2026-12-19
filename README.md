# FlashGuard

**A secure UDS bootloader and over-the-air reprogramming stack for automotive ECUs: signed A/B images,
anti-rollback fuses, trial boots with automatic rollback, and evidence that a power cut at any flash
operation cannot brick the ECU. It builds, runs and is verified entirely on a Linux machine: no ECU, no
CAN hardware, no root.**

| | |
|---|---|
| **Target code** | Freestanding C11: no heap, no static state, no libc beyond `mem*`, no floating point. 20.8 KB of code and constants on Cortex-M3, 1.9 KB of RAM for the whole bootloader state. Cross-compiles clean for Cortex-M0+, M3, M4, M33 and RV32IMC. |
| **Protocols** | UDS (ISO 14229-1) over ISO-TP (ISO 15765-2) over CAN, with a bit-accurate bus model |
| **Cryptography** | Ed25519 image signatures, SHA-256 payload hash, AES-128-CMAC SecurityAccess, CRC-32, all cross-checked against OpenSSL, `hashlib` and `zlib` |
| **Fault model** | Power cut inside every flash erase, flash program and fuse burn of an update, at every tear variant of the operation: 204 single-fault points, 108 double-fault points, 325 retry points |
| **Evidence** | 154 C test cases (172,635 assertions) and 273 Python tests, 21 of 21 injected defects caught by mutation testing, AddressSanitizer, UBSan and Valgrind clean, 77 requirements traced to tests |
| **Drivers** | UN R156 (software update management), UN R155 and ISO/SAE 21434 (cybersecurity engineering). The mapping is in [docs/SECURITY.md](docs/SECURITY.md); it is not a conformity claim |

```text
$ fg_flash flash rollback.fgimg
FAILED at 'verify and commit': negative response 0x72 (GeneralProgrammingFailure) - the ECU rejected the image: ROLLBACK
$ fg_flash flash forged.fgimg
FAILED at 'verify and commit': negative response 0x72 (GeneralProgrammingFailure) - the ECU rejected the image: BAD_SIGNATURE
$ fg_flash flash v3.fgimg --inject-cut 9:3
POWER CUT during the update (transfer data): the supply failed while the ECU was writing.
$ fg_flash power on
ECU is application; boots 7, running slot B, fuses svn 2, violations 0
```

## 1. The engineering problem

A software update is the most dangerous thing an ECU ever does. It rewrites the code that decides whether
the vehicle is safe, over a network an attacker may reach, on a supply that can disappear at any
microsecond. UN R156 turns that into a type-approval question: the vehicle must protect the authenticity
and integrity of updates and must be able to recover from a failed or interrupted one. The bootloader is
where those requirements become code, and it has to hold five guarantees at the same time:

| Guarantee | What it means here | How it is enforced |
|---|---|---|
| **Authenticity** | Only software signed by a trusted OEM key, for this hardware, ever executes | Ed25519 over a header that commits to the payload's SHA-256 and to the hardware id; checked at install **and again at every boot**; revocable keys |
| **Freshness** | A genuine but old, vulnerable version cannot be put back | Security version number (SVN) in a 256-fuse thermometer code in OTP; fuses advance only when the new software has proved itself |
| **Atomicity** | A power cut at any instant leaves an ECU that can still start verified software or be re-flashed | A/B slots; the running image is never touched; one append-only, CRC-protected commit record decides everything; exhaustive tear-testing |
| **Recoverability** | A signed update that turns out bad in the field is abandoned by the ECU itself | Trial boots: the application must confirm itself within 3 boots, otherwise the previous confirmed image is restored |
| **Access control** | Only an authorised tester can reprogram | Programming session, `0x27` SecurityAccess with an AES-CMAC challenge, a persistent attempt counter and a 10 s lock-out that a reset cannot shorten |

FlashGuard is the ECU side of that path (bootloader and UDS server), the tester side (a command-line
flasher and an image builder), a hardware-free simulation of everything in between, and the test
programme that argues each guarantee from evidence rather than from assertion.

## 2. What is in the box

* `src/`: the portable bootloader (3,051 lines of freestanding C11, with 1,028 lines of headers in
  `include/fg/`): ISO-TP, the UDS server core,
  the programming engine, the boot manager, SecurityAccess, the image verification chain, the boot
  control block, and the cryptography (Ed25519 verification, SHA-2, AES-CMAC, CRC).
* `sim/`: the virtual ECU platform: NOR flash with program-word and erase semantics, OTP fuses, an HSM
  and TRNG model, a CAN controller and bus with arbitration and error injection, an application model
  (good, never-confirms, crashing, hanging software), and the **power-fault engine** that cuts the supply
  inside any flash or fuse operation.
* `tools/`: `fg_imgtool` (build, sign and inspect images), `fg_ecu_sim` (the real-time virtual ECU behind a
  Unix socket), and the Python tester `fg_flash.py` that talks to it through `python-can`, `can-isotp` and
  `udsoncan`: three independent open-source libraries that share no code with the ECU.
* `tests/`: C unit and integration suites, differential cross-checks against OpenSSL, system tests with the
  real-time ECU, and hygiene tests of the target-code rules.
* `scripts/`: mutation testing, requirement traceability, the target-code checker and the end-to-end demo.
* `docs/`: architecture, protocols, security design, requirements, traceability and the verification report.

## 3. System architecture

```mermaid
flowchart LR
    T["Tester<br/>tools/fg_flash.py<br/>udsoncan · can-isotp · python-can"]
    B["Virtual CAN bus<br/>sim/sim_can.c<br/>bit-exact timing, arbitration,<br/>error and loss injection"]
    E["Virtual ECU<br/>the production bootloader<br/>plus an application model"]
    P["Fault injector<br/>sim/sim_power.c"]
    L[("candump -L log")]
    T <-->|"CAN frames<br/>0x7E0 · 0x7DF · 0x7E8"| B
    B <--> E
    B --> L
    P -.->|"cuts power inside any erase,<br/>program or fuse burn"| E
```

```mermaid
flowchart TB
    subgraph Core["Portable target code: freestanding C11, no malloc, no static state"]
        BLC["fg_bl<br/>main loop, service table, DIDs"]
        UDS["fg_uds<br/>sessions, S3, NRC order,<br/>response pending"]
        TP["fg_isotp<br/>ISO 15765-2"]
        PROG["fg_prog<br/>erase · download · verify · commit"]
        SA["fg_sa<br/>SecurityAccess"]
        BOOT["fg_boot<br/>boot decision, trial boots,<br/>rollback, fuse reconciliation"]
        IMG["fg_image<br/>FGIMG v1 verification chain"]
        META["fg_meta<br/>boot control block log"]
        CRY["crypto<br/>SHA-256 · SHA-512 · Ed25519 verify<br/>AES-128-CMAC · CRC"]
        BLC --> UDS --> TP
        BLC --> PROG
        BLC --> SA
        BLC --> BOOT
        PROG --> IMG
        PROG --> META
        BOOT --> IMG
        BOOT --> META
        SA --> META
        IMG --> CRY
    end
    HAL["fg_hal_t, the only porting interface<br/>flash · OTP fuses · HSM · TRNG · CAN · clock ·<br/>no-init RAM · reset · start_image"]
    Core --> HAL
    HAL --> SIM["Simulated platform (sim/)<br/>NOR flash, OTP, HSM, TRNG,<br/>CAN controller, fault injection"]
    HAL -.-> REAL["A real port: the MCU's drivers"]
```

The same C code runs in two harnesses. The **lock-step world** (one process, one deterministic virtual
clock, power cuts delivered with `longjmp` from inside the flash model) runs the C suites and the
exhaustive campaigns. The **real-time ECU** (`fg_ecu_sim`, wall clock, Unix socket carrying CAN frames
and a control channel) lets independent Python tools drive the very same bootloader as if it were on a
bus. Porting to a microcontroller means implementing the sixteen callbacks of `fg_hal_t`
(`include/fg/fg_hal.h`); nothing else in `src/` touches hardware. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
has the full picture.

## 4. How an update works

```mermaid
sequenceDiagram
    participant T as Tester
    participant A as Application (running)
    participant B as Bootloader
    T->>A: 22 F186 / F189 identify, 10 03, 85 02, 28 03 01
    T->>A: 10 02 programming session
    A->>B: write no-init request, reset
    Note over B: starts in the programming session
    T->>B: 10 02 (repeated: restarts the procedure, clears any security state)
    T->>B: 27 11 request seed
    B-->>T: 67 11 seed
    T->>B: 27 12 key = AES-CMAC(K, 01 ‖ seed)
    B-->>T: 67 12
    T->>B: 2E F15A fingerprint
    T->>B: 31 01 FF00 erase
    Note over B: BCB commit "target WRITING", then 4 sector erases (NRC 78 while busy)
    B-->>T: 71 01 FF00
    T->>B: 34 00 44 10000000 length
    loop every block of at most 1024 bytes
        T->>B: 36 BSC data
        Note over B: program page, read back, compare
    end
    T->>B: 37 transfer exit
    T->>B: 31 01 FF01 verify and commit
    Note over B: full verification chain on the flash contents,<br/>then ONE atomic BCB record: target PENDING, active, trial = 3
    B-->>T: 71 01 FF01 (or NRC 72, reason in DID F1A3)
    T->>B: 11 01 reset
    Note over B: boot decision: verify, trial_left 3 to 2, start
    B->>A: new image runs
    A->>A: self test
    A->>B: confirm: BCB record CONFIRMED, then burn the SVN fuse
```

Three design rules make this sequence safe to interrupt:

1. **The running image is never written.** The tester addresses a logical window (`0x10000000`); the
   bootloader maps it onto the slot that is not running and never onto the only `CONFIRMED` image.
2. **One record decides.** Verification runs on the flash contents after the download; only then is a single
   64-byte record appended that makes the new image `PENDING`, active and on trial. Before that record the
   old image is the answer after any reset; after it, the new one is.
3. **Trust is earned.** The new image is started for at most three trial boots. It must call
   `fg_boot_confirm()`; only then does its slot become `CONFIRMED` and its security version reach the fuses.

## 5. State machines

**Slot life cycle** (persisted in the boot control block):

```mermaid
stateDiagram-v2
    [*] --> EMPTY
    EMPTY --> WRITING: update starts
    CONFIRMED --> WRITING: slot is the update target
    PENDING --> WRITING: slot is the update target
    INVALID --> WRITING: slot is the update target
    WRITING --> PENDING: image verified, one atomic record
    PENDING --> CONFIRMED: application confirms
    PENDING --> INVALID: trial boots used up or verification fails
    CONFIRMED --> INVALID: verification fails at boot
```

**Boot decision** (every reset): the fuses are reconciled first, then slots are tried active-first, and
every state change is persisted in a single record before control is handed over; if that write fails the
image is not started.

```mermaid
flowchart TD
    S([power-up or reset]) --> L["load the BCB: newest valid record<br/>or the factory default"]
    L --> R["reconcile the OTP fuses: burn up to the<br/>highest SVN of any CONFIRMED slot"]
    R --> Q{"application asked to stay<br/>(no-init word)?"}
    Q -->|yes| STAY(["stay in the bootloader,<br/>programming session"])
    Q -->|no| C{"next slot to look at:<br/>the active one first, then the other"}
    C -->|CONFIRMED| V1["verify the image completely"]
    C -->|"PENDING, trial_left above 0"| V2["verify the image completely"]
    C -->|"PENDING, trial_left = 0"| X1["mark INVALID: rollback"]
    C -->|"EMPTY, WRITING or INVALID"| M
    V1 -->|ok| PICK["slot chosen"]
    V1 -->|fails| X2["mark INVALID"]
    V2 -->|ok| DEC["trial_left = trial_left - 1"]
    V2 -->|fails| X2
    DEC --> PICK
    X1 --> M{"another slot left?"}
    X2 --> M
    M -->|yes| C
    M -->|no| NONE(["stay: no valid image,<br/>diagnostic session"])
    PICK --> W["persist every change in ONE BCB record<br/>if that fails, never start the image"]
    W --> GO(["hand over to the slot"])
```

**Programming engine** (`fg_prog`): any error or session change returns it to `IDLE`, and the tester
fingerprint has to be written again before the next erase.

```mermaid
stateDiagram-v2
    [*] --> IDLE
    IDLE --> ERASING: routine FF00
    ERASING --> ERASED: last sector erased
    ERASED --> DOWNLOADING: request download
    DOWNLOADING --> DOWNLOADED: last block, transfer exit
    DOWNLOADED --> VERIFYING: routine FF01
    VERIFYING --> COMMITTED: verified, atomic commit
    ERASING --> IDLE: error or session change
    DOWNLOADING --> IDLE: error or session change
    VERIFYING --> IDLE: refused
    COMMITTED --> IDLE: new request
```

**SecurityAccess** (`0x27`, level `0x11`/`0x12`): the attempt counter is written to flash *before* the key
is compared, so switching the supply off after a wrong guess does not give the attacker another try.

```mermaid
stateDiagram-v2
    [*] --> Locked
    Locked --> SeedIssued: 27 11 (fewer than 3 failures)
    SeedIssued --> Unlocked: 27 12 correct key, counter cleared
    SeedIssued --> Locked: 27 12 wrong key, NRC 35, counter plus 1
    SeedIssued --> LockedOut: third wrong key, NRC 36
    LockedOut --> LockedOut: 27 11, NRC 37
    LockedOut --> Locked: 10 s elapsed, exactly one more attempt
    Unlocked --> Locked: session change, S3 timeout or reset
```

The image verification chain, in the order the bootloader applies it, stops at the first failure and reports
its reason in data identifier `0xF1A3`:

`magic` → `format, flags, reserved bytes, svn ≤ 255` → `size` → `hardware id` → `trust anchor present` →
`key not revoked` → `Ed25519 signature` → `SVN against the fuses` → `SHA-256 of the payload`
(verdicts `BAD_MAGIC`, `BAD_FORMAT`, `BAD_SIZE`, `HW_MISMATCH`, `UNKNOWN_KEY`, `KEY_REVOKED`, `BAD_SIGNATURE`,
`ROLLBACK`, `BAD_HASH`). Cheap rejections come first and the payload hash, which needs the whole payload,
comes last. The comparison with the fuses follows the signature check, so a forged image is reported as
`BAD_SIGNATURE` and only an authentic one can be called a `ROLLBACK`.

## 6. Memory map and persistent state

```text
0x08000000  bootloader (write protected)             32 KiB
0x08008000  boot control block, sector 0              4 KiB
0x08009000  boot control block, sector 1              4 KiB
0x0800A000  reserved                                 24 KiB
0x08010000  application slot A                       16 KiB
0x08014000  application slot B                       16 KiB
0x08018000  end of flash                             96 KiB in total

0x10000000  UDS "update window": a logical address that the bootloader maps onto the slot
            that is not running; the tester never names a physical address
```

The flash model is NOR: 8-byte program words that can only clear bits, 256-byte pages, 4 KiB sectors,
erased state `0xFF`. The bootloader never programs a word twice and never erases a sector that holds
the only copy of anything it still needs.

**Boot control block (BCB).** The only mutable bootloader state is an append-only log of 64-byte records
over two sectors (magic `FGBC`, sequence number, active slot, the two slot states, trial boots left,
SecurityAccess failure counter, versions, SVNs, the tester fingerprint, CRC-32). The valid record with
the highest sequence number wins; a torn record fails its CRC and is ignored, so one record changes slot
state, active slot, trial counter and SVN together or not at all. When a sector is full the *other* one
(superseded records only) is erased, so the newest record is never in the sector being erased. Layout and
the argument are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

**Firmware image (FGIMG v1).** A 128-byte little-endian header in front of the payload:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | magic `FGIM` |
| 4 | 2 | format version (`1`) |
| 6 | 2 | key id (index of the trust anchor) |
| 8 | 4 | image size (payload bytes) |
| 12 | 4 | version (`major<<24 \| minor<<16 \| patch`) |
| 16 | 4 | security version number (SVN, at most 255) |
| 20 | 4 | hardware id |
| 24 | 8 | flags and reserved, must be 0 |
| 32 | 32 | SHA-256 of the payload |
| 64 | 64 | Ed25519 signature over `"FGIMG-v1" ‖ header[0..64)` |

The signature covers the first 64 bytes of the header, which include the payload digest, so it commits to
the payload, the version, the SVN and the hardware id in one shot. `fg_imgtool` builds images in C with the
bootloader's own code; `tools/fgimage.py` builds the same images independently in Python on OpenSSL, and
the test suite requires the two to agree byte for byte.

## 7. Protocol summary

CAN ids: tester to ECU `0x7E0` (physical) and `0x7DF` (functional), ECU to tester `0x7E8`. Frames are padded
with `0xAA`; the ECU advertises block size 0, STmin 0 and N_Bs = N_Cr = 1000 ms. UDS timing: P2 = 50 ms,
P2* = 5000 ms (extended wait announced with NRC `0x78`), S3 = 5 s.

| SID | Service | Session | Needs unlock |
|---|---|---|---|
| `0x10` | DiagnosticSessionControl | all | no |
| `0x11` | ECUReset (`01` hard, `03` soft) | default, programming | no |
| `0x22` | ReadDataByIdentifier | default, programming | no |
| `0x27` | SecurityAccess (`11` seed, `12` key) | programming | no |
| `0x2E` | WriteDataByIdentifier (`F15A` fingerprint only) | programming | **yes** |
| `0x31` | RoutineControl (`FF00` erase, `FF01` verify and commit) | programming | **yes** |
| `0x34` | RequestDownload | programming | **yes** |
| `0x36` | TransferData (blocks of up to 1024 bytes) | programming | **yes** |
| `0x37` | RequestTransferExit | programming | **yes** |
| `0x3E` | TesterPresent | all | no |

Negative responses are evaluated in one fixed order (`0x11`, `0x7F`, `0x12`, `0x7E`, `0x13`, `0x33`, then the
service). Functional requests never produce a negative response for an unsupported
service or session. A refused image answers `0x72` and the reason is readable in data identifier `0xF1A3`.
Everything else, including the data identifiers and a real candump excerpt, is in
[docs/PROTOCOLS.md](docs/PROTOCOLS.md).

## 8. Quick start

**Prerequisites** (Ubuntu 24.04, the only distribution tried, shown): a C11 compiler (gcc 13 and clang 18 were
used), CMake (3.28 was used; the build files declare 3.16 as the minimum), Ninja, and Python with `pip` and
`venv` (3.12, the version of Ubuntu 24.04, and 3.13 were both run). `clang` is needed for the cross-compilation
checks of the target code; `clang-tidy`, `valgrind` and `gcovr` are optional.

```bash
sudo apt-get install -y build-essential cmake ninja-build python3 python3-venv clang clang-tidy valgrind

cd flashguard                            # the unpacked archive, or your clone of the repository
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt          # python-can, can-isotp, udsoncan, cryptography, pytest
```

**Build and run every automated check** (about 3 minutes on two cores):

```bash
cmake -S . -B build -G Ninja             # default build type: RelWithDebInfo, warnings are errors
cmake --build build
ctest --test-dir build --output-on-failure -j2
```

`ctest` runs 17 tests: the 14 C executables (154 cases) and the three Python suites (`pytest_hygiene`,
`pytest_crosscheck`, `pytest_system`; select them with `-L python`, skip them with `-LE python`).
With `-DFG_PYTHON_TESTS=OFF` the build needs no Python at all.

**The end-to-end demonstration** (about 10 seconds, 40 checked steps; stops with a non-zero status if any
step does not behave exactly as documented):

```bash
scripts/demo.sh
```

**By hand**, against the virtual ECU (keep the socket path short, `AF_UNIX` allows 107 bytes):

```bash
export FG_SOCK=/tmp/fg.sock
build/fg_ecu_sim --socket $FG_SOCK --log /tmp/fg_bus.log &       # prints "ready" when it listens
ecu() { python3 tools/fg_flash.py --socket "$FG_SOCK" --test-keys "$@"; }

ecu info                                                          # identify: software 1.0.0 in slot A
build/fg_imgtool build --key-id 1 --version 0x01010000 --svn 2 --payload-size 3000 -o /tmp/v2.fgimg
build/fg_imgtool info /tmp/v2.fgimg --otp-svn 1                   # the bootloader's own verification code
ecu -v flash /tmp/v2.fgimg --wait-confirm 5                       # UDS over ISO-TP, every step shown
ecu info                                                          # software 1.1.0 in slot B, both CONFIRMED

build/fg_imgtool build --key-id 1 --version 0x01000000 --svn 1 --payload-size 3000 -o /tmp/old.fgimg
ecu flash /tmp/old.fgimg                                          # genuine but older: refused, ROLLBACK

build/fg_imgtool build --key-id 1 --version 0x01020000 --svn 2 --payload-size 3000 -o /tmp/v3.fgimg
ecu flash /tmp/v3.fgimg --inject-cut 9:3                          # power fails inside flash operation number 9, torn as variant 3
ecu power on                                                      # the supply returns, the bootloader restarts
ecu info                                                          # software 1.1.0 untouched, slot A left WRITING
ecu flash /tmp/v3.fgimg --wait-confirm 5                          # the same update again: slot A is reused, succeeds

kill %1                                                           # stop the virtual ECU
```

The interrupted update left slot A in the state `WRITING`: a slot that is never started. The running software
in slot B was never touched, and the retried update erased slot A and completed. The exit status of
`fg_flash` is 0 on success, 1 when the ECU refuses or the procedure fails, 2 for a usage or bus error and 3
for an injected power cut. `ecu --json info` prints machine-readable output.

**Build options and individual gates**

| Command | What it does |
|---|---|
| `cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug` | Debug build (`Release` and `RelWithDebInfo` also verified) |
| `-DFG_SANITIZE=ON` | AddressSanitizer and UndefinedBehaviorSanitizer, undefined behaviour aborts |
| `-DFG_COVERAGE=ON` | gcov instrumentation; configure a separate directory (`-B build-cov`, `-DCMAKE_BUILD_TYPE=Debug`), build, run `ctest -j2` there, then `gcovr -r . --object-directory build-cov --filter 'src/' --gcov-suspicious-hits-threshold 1000000000000 --print-summary` (`gcovr` comes from `requirements-dev.txt`) |
| `-DFG_WERROR=OFF` | warnings no longer fail the build (on by default) |
| `-DFG_PYTHON_TESTS=OFF` | do not register the Python suites |
| `python3 scripts/check_target_code.py --require-cross` | freestanding, allocation-free, size-budgeted target code, cross-compiled for five architectures |
| `clang-tidy -p build --quiet src/*/*.c sim/*.c tools/*.c` | static analysis, warnings are errors, zero findings |
| `python3 scripts/check_traceability.py --check` | every requirement has a test, every test names its requirements, the matrix is current |
| `python3 scripts/mutation_check.py` | 21 deliberate defects, each must make a test fail (about 6 minutes) |

## 9. Verified results

Everything in this section was produced by the commands of section 8 on the tree in this repository (gcc 13.3
and clang 18.1.3, CMake 3.28, Ninja 1.11, Python 3.13, two CPU cores, no hardware; the whole `ctest` run also
passes with Python 3.12.3, the interpreter of Ubuntu 24.04). The full report, with the
strategy, the per-suite inventory, the mutation table, per-file coverage and a list of what is **not**
verified, is [docs/VERIFICATION.md](docs/VERIFICATION.md).

### 9.1 Every automated check, from a clean copy of the tree

Configure, build and `ctest` on a fresh copy of the finished repository took 195 seconds in total (a few
seconds to configure and build, 191 s of tests; the real-time system suite is the long one):

```text
$ ctest --test-dir build --output-on-failure -j2
 1/17 Test  #1: test_sim_flash ...................   Passed    0.00 sec
 2/17 Test  #2: test_sim_can .....................   Passed    0.00 sec
 3/17 Test  #3: test_isotp_rx ....................   Passed    0.00 sec
 4/17 Test  #5: test_uds_core ....................   Passed    0.00 sec
 5/17 Test  #4: test_isotp_tx ....................   Passed    0.01 sec
 6/17 Test  #6: test_bcb_codec ...................   Passed    0.00 sec
 7/17 Test  #7: test_meta_log ....................   Passed    0.03 sec
 8/17 Test  #9: test_boot_manager ................   Passed    0.11 sec
 9/17 Test  #8: test_image .......................   Passed    0.79 sec
10/17 Test #11: test_flash_flow ..................   Passed    0.41 sec
11/17 Test #12: test_bl_security .................   Passed    0.02 sec
12/17 Test #13: test_bl_update_rules .............   Passed    0.17 sec
13/17 Test #10: test_boot_cuts ...................   Passed    8.21 sec
14/17 Test #14: test_update_power_loss ...........   Passed   21.26 sec
15/17 Test #15: pytest_hygiene ...................   Passed   21.54 sec
16/17 Test #16: pytest_crosscheck ................   Passed    5.68 sec
17/17 Test #17: pytest_system ....................   Passed  155.48 sec

100% tests passed, 0 tests failed out of 17

Label Time Summary:
python    = 182.70 sec*proc (3 tests)

Total Test time (real) = 191.06 sec
```

Behind those 17 lines are **154 C test cases with 172,635 assertions** (115 unit, 39 integration) and **273 Python
tests** (17 hygiene, 185 cross-check, 71 system). The same 14 C executables also pass with gcc and clang, in
Debug and Release, without a single compiler warning, and under AddressSanitizer plus UndefinedBehaviorSanitizer;
ten of them (the ones that finish in reasonable time) are clean under Valgrind's full leak check.

### 9.2 The power-loss campaign

`build/test_update_power_loss` (21 s) runs a complete update once to number every erase, program and fuse burn
it performs, then repeats the update from scratch with the supply cut at each of them, in every way the
operation can be torn (an erase stopped at a quarter, half or all of the sector or left random; a program word
with an arbitrary subset of its bits cleared; a fuse burnt or not). After each cut the ECU is powered up again
and must run verified software, never hand control to an unverified image, never break a flash-model rule, and
accept a complete new update:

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

The 37 cuts that ended on the **new** software are exactly those at or after the instant the commit record
became whole: the one variant of the commit record's own write in which all eight words landed, all 17 variants
of each of the two records written after it (first boot, confirmation), and both fuse variants (1 + 17 + 17 + 2).
The other 167 end on the old software, and none ends anywhere else; [section 4 of the verification
report](docs/VERIFICATION.md#4-power-loss-campaigns) tabulates the split per operation. A sample of the same exercise runs again
against the real-time ECU and the independent Python tester (`tests/system/test_power_loss_system.py`, 21 tests).

### 9.3 Mutation testing: do the tests notice when the security logic is wrong?

`scripts/mutation_check.py` copies the sources to a scratch directory, injects one deliberate defect at a time
(the kind a careless refactoring or review would let through), rebuilds, and demands that at least one suite
fails. Excerpt of the final run (all 21 are listed in [docs/VERIFICATION.md](docs/VERIFICATION.md#6-mutation-testing)):

```text
M08  killed    image signature is not enforced
     test_image, test_flash_flow   [4 s]
M09  killed    payload hash is not enforced
     test_image, test_boot_manager, test_boot_cuts, test_flash_flow   [18 s]
M13  killed    the anti-rollback fuses are burnt before the confirmation is logged
     test_boot_cuts   [17 s]
M16  killed    the SecurityAccess attempt counter is never written to flash
     test_bl_security   [15 s]
M18  killed    any key unlocks the bootloader
     test_bl_security   [17 s]
M20  killed    the ECU resets before its response has left the CAN controller
     test_flash_flow, test_bl_security, test_bl_update_rules, test_update_power_loss   [7 s]

mutation score: 21/21 mutants killed
```

### 9.4 Static analysis, coverage and footprint

| Gate | Result |
|---|---|
| Compiler | `-std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wcast-align -Wpointer-arith -Wundef -Wformat=2 -Werror`: no warnings on gcc and clang |
| clang-tidy 18 | `clang-analyzer`, `bugprone`, `cert`, `misc`, `performance`, `portability`, warnings as errors: 0 findings over `src/`, `sim/` and `tools/` |
| Coverage of `src/` by the C suites | 97.7 % lines (1,780 of 1,822), 99.3 % functions, 90.5 % branches; the report accounts for each of the 42 uncovered lines (15 are error returns for flash I/O failures that the model never produces, 6 are crypto corners that the Python cross-check exercises instead) |
| Sanitizers, Valgrind | ASan + UBSan: 14 of 14 suites clean; Valgrind memcheck with full leak check: 10 of 10 suites clean |
| Differential tests | SHA-256, SHA-512, Ed25519, AES-CMAC and CRC-32 against OpenSSL, `hashlib` and `zlib`; the image builder byte for byte; 286 images (36 hand-built, 250 randomly damaged) judged identically by the C verifier and an independent Python implementation |
| Traceability | 77 requirements, each with at least one test; 217 tagged tests, each naming defined requirements |

The target-code checker (`scripts/check_target_code.py --require-cross`, 2 s) proves the portability claims: a
source scan of the 30 target files, every header compiled alone and twice, and 65 freestanding cross-compilations
(13 sources for each of 5 targets), whose objects an ELF reader audits for undefined symbols and for `.data` and
`.bss`. Code and constants in bytes at `-Os`, with no `.data` and no `.bss` on any target:

| Component | Cortex-M0+ | Cortex-M3 | Cortex-M4 | Cortex-M33 | RV32IMC |
|---|---:|---:|---:|---:|---:|
| Ed25519 verification | 4,338 | 4,478 | 4,462 | 4,462 | 5,032 |
| SHA-512 | 2,134 | 2,244 | 2,244 | 2,244 | 2,478 |
| SHA-256 | 1,134 | 1,140 | 1,140 | 1,140 | 1,394 |
| AES-128-CMAC and CRC-32 | 1,252 | 1,326 | 1,326 | 1,326 | 1,510 |
| ISO-TP and UDS core | 4,620 | 4,380 | 4,384 | 4,384 | 4,908 |
| Bootloader, boot manager, programming engine, SecurityAccess, image and log | 7,155 | 7,261 | 7,263 | 7,263 | 8,443 |
| **Total** (budget 24,576) | **20,633** | **20,829** | **20,819** | **20,819** | **23,765** |

The whole bootloader state is 1,912 bytes of RAM; the deepest call chain (signature verification) needs about
4.2 KiB of stack by the compiler's static estimate, so a port should reserve 6 KiB.

### 9.5 The end-to-end demonstration

`scripts/demo.sh` (9 s, 40 checked steps) starts the virtual ECU and drives it with the Python tester through
the whole life of an ECU: update, four hostile images, a power cut in the middle of an update, and a clean
retry. It stops with a non-zero status if any step differs from what is documented. The four hostile images
are made from genuine ones, and each is refused for its own reason:

| Image | How it was made | Verdict reported by the ECU |
|---|---|---|
| `rollback.fgimg` | genuine and correctly signed, but security version 1 while the fuses already say 2 | `ROLLBACK` |
| `unknown_key.fgimg` | the key id in the header changed to 3, which no trust anchor holds | `UNKNOWN_KEY` |
| `tampered.fgimg` | one payload byte changed after signing | `BAD_HASH` |
| `forged.fgimg` | one signature byte changed | `BAD_SIGNATURE` |

Each is rejected at `verify and commit` with `negative response 0x72 (GeneralProgrammingFailure)`; the
verdict is also readable afterwards in the diagnostic identifier `F1A3`. The ECU keeps running its confirmed
software throughout. Verbatim output of the next two steps, a supply failure in the middle of an update and the
retry (the timing figure varies from run to run):

```text
== 5. The supply fails in the middle of an update (inside flash operation number 9, torn as variant 3)
$ fg_flash flash v3.fgimg --inject-cut 9:3
flashing v3.fgimg (3128 bytes)
POWER CUT during the update (transfer data): the supply failed while the ECU was writing.
use 'power on' and 'info' to see how the bootloader recovers
[exit status 3]
$ fg_flash power on
ECU is application; boots 7, running slot B, fuses svn 2, violations 0
$ fg_flash info
  mode                   application
  diagnostic session     default
  active slot            B  (software 1.1.0)
  slot A                 WRITING
  slot B                 CONFIRMED
  trial boots left       0
  application confirmed  True

== 6. A clean retry
$ fg_flash flash v3.fgimg --wait-confirm 5
flashing v3.fgimg (3128 bytes)
SUCCESS: 3128 bytes in 4 blocks of up to 1024, 0.43 s
  now running software 1.2.0 from slot A
  the application confirmed itself
$ fg_flash info
  mode                   application
  diagnostic session     default
  active slot            A  (software 1.2.0)
  slot A                 CONFIRMED
  slot B                 CONFIRMED
  trial boots left       0
  application confirmed  True
```

`violations 0` is the flash model's contract checker: no word programmed twice, no write outside a page, no
write into the protected bootloader region, no fuse burnt out of order.

### 9.6 What is on the wire

The simulator writes every frame in `candump -L` format. This is the SecurityAccess exchange of the demonstration
(frames 50 to 60 of 3,481); `7E0` is the tester, `7E8` the ECU. The annotated version is in
[docs/PROTOCOLS.md](docs/PROTOCOLS.md#log-excerpt); the bytes are identical from run to run, only the timestamps move:

```text
(0.681922) vcan0 7E8#065002003201F4AA
(0.683491) vcan0 7E0#022711AAAAAAAAAA
(0.683725) vcan0 7E8#1012671127D452F9
(0.684948) vcan0 7E0#300000AAAAAAAAAA
(0.685182) vcan0 7E8#21644167C6903317
(0.685412) vcan0 7E8#22E5170442F1AAAA
(0.687617) vcan0 7E0#101227123ED9D43D
(0.687853) vcan0 7E8#300000AAAAAAAAAA
(0.688909) vcan0 7E0#21F07FB2DAE647F3
(0.689139) vcan0 7E0#22B549512E8EAAAA
(0.689723) vcan0 7E8#026712AAAAAAAAAA
```

Read it as: the ECU confirms the programming session (`50 02`, P2 = 50 ms, P2\* = 5000 ms); the tester asks for a
seed (`27 11`); the ECU answers with `67 11` and a 16-byte seed, which needs a first frame and two consecutive
frames; the tester answers with `27 12` and the 16-byte AES-CMAC key; the ECU grants access (`67 12`).

## 10. Repository layout

```text
flashguard/
├── CMakeLists.txt            build, options, the 17 ctest registrations, the target-code checks
├── include/fg/               headers of the target code: HAL, flash layout, image, BCB, ISO-TP, UDS, crypto
├── src/
│   ├── crypto/               SHA-256, SHA-512, Ed25519 verification, AES-128-CMAC, CRC-32 (fg_ed25519_sign.c: host only)
│   ├── proto/                ISO-TP transport (ISO 15765-2) and UDS server core (ISO 14229-1)
│   └── boot/                 image verification, boot control block log, boot manager, programming engine,
│                             SecurityAccess, and the bootloader that ties them together (fg_bl.c)
├── sim/                      the virtual platform: NOR flash with tearing, OTP fuses, HSM, CAN bus, power-cut
│                             engine, complete ECU, application model, factory provisioning, in-process tester
├── tools/
│   ├── fg_ecu_sim.c          the virtual ECU as a real-time process on a Unix socket
│   ├── fg_imgtool.c          build, sign and inspect FGIMG images (fg_imgbuild.*: builder and TEST-ONLY keys)
│   ├── fg_flash.py           the Python UDS tester and command-line tool (fgcan.py: bus client)
│   └── fgimage.py            an independent implementation of the image format, written from the specification
├── tests/
│   ├── unit/                 transport, UDS core, BCB codec and log, image, boot manager, boot cuts, models (115 cases)
│   ├── integration/          bootloader conformance, flash flow, the power-loss campaigns (39 cases)
│   ├── crosscheck/           C crypto and image code against OpenSSL, hashlib, zlib and fgimage.py (185 tests)
│   ├── system/               the real-time ECU with python-can, can-isotp, udsoncan and fg_flash.py (71 tests)
│   └── hygiene/              the target-code rules and the cross-compilations (17 tests)
├── scripts/
│   ├── demo.sh               the end-to-end demonstration of section 9.5
│   ├── mutation_check.py     21 injected defects that the tests must catch
│   ├── check_target_code.py  portability, footprint and cross-compilation checks
│   └── check_traceability.py requirements to tests, generates docs/TRACEABILITY.md
├── cross/freestanding/       the minimal string.h used by the bare-metal cross-compilations
├── docs/                     see section 11
├── .github/workflows/ci.yml  seven CI jobs: compiler matrix, sanitizers, coverage, Python, analysis, demo, mutation
└── requirements.txt, requirements-dev.txt, pytest.ini, .clang-tidy, .editorconfig, .gitignore, LICENSE
```

The target code is exactly `src/` plus `include/fg/`: 4,079 lines of C11 (3,306 without comments and blank lines)
with no dynamic allocation, no recursion, no `.data` or `.bss`, written against the 16-callback `fg_hal_t`.
Everything else is host-side.

## 11. Documentation

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | layers, HAL, memory map, boot control block, boot decision, the update procedure, why a power cut anywhere is safe, SecurityAccess, footprint, design decisions and trade-offs (six diagrams) |
| [docs/PROTOCOLS.md](docs/PROTOCOLS.md) | ISO-TP timing and framing as implemented, every UDS service and response code, the image format byte by byte, the simulator's gateway and control channel, an annotated bus log |
| [docs/SECURITY.md](docs/SECURITY.md) | assets, threat model, mechanism-to-evidence table, mapping to UN R155/R156 and ISO/SAE 21434, SecurityAccess and anti-rollback in detail, limits and non-goals, how to report a vulnerability |
| [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) | the 77 requirements, in nine groups |
| [docs/TRACEABILITY.md](docs/TRACEABILITY.md) | generated matrix: every requirement and the tests that verify it |
| [docs/VERIFICATION.md](docs/VERIFICATION.md) | strategy, results, campaigns, mutation table, coverage per file, reproduction commands, what is not verified |

## 12. What this project is not

* It runs on a model of the hardware. Flash, fuses, HSM, TRNG, CAN controller and clock are simulated, and the
  power-cut model is a documented abstraction of what a cut does to NOR cells. A port must implement `fg_hal_t`
  for its MCU and prove that its flash, fuse and HSM behave as the model assumes.
* Driver-level I/O errors without a power cut are not injected, there is no worst-case timing or measured stack
  usage on a target, and side channels and physical attacks are out of scope.
* The bootloader itself is not updatable, images are signed but not encrypted, CAN frames are not authenticated,
  and the vehicle-level rules of UN R156 (battery state, driver consent, campaign management) are not
  implemented. The mapping to UN R155/R156 and ISO/SAE 21434 shows which mechanism addresses which concern; it
  is not a conformity claim.
* No ISO 14229 or ISO 15765 conformance tool and no OEM test specification was run. Interoperability is shown
  with three independent open-source libraries (python-can, can-isotp, udsoncan); the data identifiers, the
  SecurityAccess algorithm and the image format are this project's own.
* The code and the tests were written and checked by one author; there has been no independent review.

Section 10 of [docs/VERIFICATION.md](docs/VERIFICATION.md) and section 8 of [docs/SECURITY.md](docs/SECURITY.md)
give the details.

## 13. Test keys are public

Every key in this repository is a **TEST-ONLY** key, and anyone can derive it:

| Key | Derivation |
|---|---|
| Image signing keys 0, 1, 2 (Ed25519) | seed = SHA-256 of the ASCII text `flashguard-test-signing-key-<id>` |
| SecurityAccess key (AES-128) | the first 16 bytes of SHA-256 of `flashguard-test-hsm-key` |

This is deliberate: the tests and the demonstration run on any machine without secret material, and the
repository is safe to publish. It also means that **nothing built from this tree is secure as it stands**. A
product needs its own trust anchors, its own SecurityAccess key inside the ECU's HSM, and a signing service
that is not a command-line tool on a laptop. Key id 3 is used in the tests as a key that the bootloader does
not know.

## 14. License and publishing

FlashGuard is released under the [MIT License](LICENSE).

To publish it on GitHub from the unpacked archive (the directory that holds this file):

```bash
git init -b main
git add .
git commit -m "FlashGuard: secure UDS bootloader and OTA reprogramming stack"
gh repo create flashguard --public --source=. --remote=origin --push
```

`gh` is GitHub's command-line tool. Without it, create an empty repository in the web interface and run the two
commands that GitHub then shows under "push an existing repository from the command line" (`git remote add
origin` and `git push -u origin main`).

The workflow in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) starts with the first push. It runs the
commands of section 8 and of [docs/VERIFICATION.md](docs/VERIFICATION.md) section 9 on `ubuntu-24.04`; it was
validated structurally and every command in it was run locally, but it has not been executed on GitHub's
runners from this environment, so look at the first run before you rely on it.
