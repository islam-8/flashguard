# FlashGuard architecture

FlashGuard is the software-update path of an automotive ECU: a secure bootloader, the diagnostic
server that reprograms it over CAN (UDS on ISO-TP), and the tooling that proves the path survives
hostile images, hostile testers and power failure at any instant. The portable core is freestanding
C11; everything around it exists to exercise that core without hardware.

This document explains how the pieces fit and why they are shaped the way they are. The wire formats
are in [PROTOCOLS.md](PROTOCOLS.md), the threat model in [SECURITY.md](SECURITY.md) and the evidence in
[VERIFICATION.md](VERIFICATION.md).

## 1. System context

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

The same C code runs in two harnesses:

| Harness | What it is | Used for |
|---|---|---|
| **Lock-step world** (`sim/sim_world.c`) | One process, one deterministic virtual clock. Tester and ECU are stepped alternately; power cuts are delivered with `longjmp` from inside the flash model. | The C unit and integration suites, and the exhaustive power-loss campaigns (hundreds of cuts per run). |
| **Real-time ECU** (`tools/fg_ecu_sim.c`) | The production bootloader plus an application model running in wall-clock time behind a Unix socket that carries CAN frames and a control channel. | The Python system tests and the `fg_flash.py` demo: independent open-source tools drive the ECU over a bus they believe is a CAN interface. |

## 2. Software layers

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

| Directory | Role | Runs on the ECU |
|---|---|---|
| `include/fg/` | Public headers; `fg_hal.h` is the porting contract | yes |
| `src/crypto/` | SHA-256, SHA-512, CRC-32, AES-128-CMAC, Ed25519 **verification** | yes |
| `src/crypto/fg_ed25519_sign.c` | Signing and key generation | **no**: host tools only |
| `src/proto/` | ISO-TP and the UDS server core | yes |
| `src/boot/` | Boot control block, image verification, boot manager, SecurityAccess, programming engine, bootloader | yes |
| `sim/` | Flash, OTP, HSM, CAN bus and controller, power-fault engine, application model, tester procedure | no |
| `tools/` | `fg_imgtool`, `fg_ecu_sim`, and the Python tester (`fg_flash.py`, `fgcan.py`, `fgimage.py`) | no |
| `tests/`, `scripts/` | Test suites and verification scripts | no |

The target code obeys a short rule set, enforced by `scripts/check_target_code.py`: only
`<stdint.h> <stddef.h> <stdbool.h> <string.h> <limits.h>`, no allocation, no I/O, no floating point, no
writable statics (every module is an explicit object that the integrator places in RAM), every loop
statically bounded, no recursion. The whole bootloader state is one `fg_bl_t` of 1912 bytes on
Cortex-M3.

## 3. The hardware abstraction layer

A port implements one struct, `fg_hal_t` (`include/fg/fg_hal.h`). All callbacks take the opaque `ctx`.

| Callback | Contract |
|---|---|
| `flash_read` / `flash_write` / `flash_erase` | NOR flash: erased state `0xFF`, programming in 8-byte words that must be blank, erase by 4 KiB sector. Return `FG_OK` or `FG_ERR_FLASH`. |
| `otp_svn_get` / `otp_svn_burn_to` | The security version number (SVN), a thermometer code in one-time-programmable fuses: monotonic by construction. |
| `otp_revoked_get` | Mask of revoked signing keys, also fuses. |
| `trng_fill` | True random numbers (SecurityAccess seeds). |
| `hsm_cmac` | AES-128-CMAC with a non-exportable key slot (the SecurityAccess key never enters RAM). |
| `now_us` | Free-running microsecond clock. All protocol timing derives from it. |
| `can_tx` / `can_rx` / `can_tx_pending` | CAN controller: transmit mailboxes, receive FIFO, and the number of frames not yet on the wire. |
| `noinit_get` / `noinit_set` | One word of RAM that survives a software reset. The application leaves the "stay in the bootloader" request here. |
| `system_reset` / `start_image` | Reset the MCU; hand over control to a slot. |

## 4. Memory map

```
0x08000000  bootloader (write protected)             32 KiB
0x08008000  boot control block, sector 0              4 KiB
0x08009000  boot control block, sector 1              4 KiB
0x0800A000  reserved                                 24 KiB
0x08010000  application slot A                       16 KiB
0x08014000  application slot B                       16 KiB
0x08018000  end of flash                             96 KiB in total

0x10000000  UDS "update window": logical address that the bootloader maps onto the slot
            that is not running; the tester never names a physical address
```

The bootloader image itself is not updatable over UDS by design: it is the root of trust, it sits in
a write-protected region, and an update window can only ever reach an application slot.

## 5. Persistent state: the boot control block

The only mutable bootloader state is the **boot control block (BCB)**, an append-only log of 64-byte
records spread over two flash sectors:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | magic `FGBC` |
| 4 | 4 | sequence number |
| 8 | 1 | active slot (`0` A, `1` B, `0xFF` none) |
| 9 | 2 | slot states (A, B) |
| 11 | 1 | trial boots left |
| 12 | 1 | SecurityAccess failure counter |
| 16 | 8 | image versions of A and B |
| 24 | 8 | SVNs of A and B |
| 32 | 16 | tester fingerprint of the last update |
| 60 | 4 | CRC-32 over bytes 0..59 |

A state change appends one record to the first blank position. The valid record with the highest
sequence number wins. This gives the three properties the rest of the design leans on:

* **Atomic commit.** A record is either completely valid or ignored: a torn program fails the CRC (or
  never reached it). One record can change slot state, active slot, trial counter, version and SVN
  together, so there is no window in which they disagree.
* **No rewrites.** Records are only programmed into blank positions, which respects NOR rules and
  spreads wear over the sector (64 records per sector).
* **Safe rollover.** When a sector is full, the *other* sector, which holds only superseded records, is
  erased and receives the next record. The newest valid record is never in the sector being erased, so a
  cut during the erase or the first program still finds it.

### Slot life cycle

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

A slot is bootable only in `CONFIRMED` or `PENDING`, and only after the complete verification chain
succeeded **in this boot**; nothing is trusted because it was valid last time.

## 6. Boot decision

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

Two decisions in this flow deserve a sentence each:

* **The trial counter is persisted before the hand-over.** A crashing or hanging new image cannot loop
  forever: boots 1 to 3 consume the trial budget, the fourth finds it empty, marks the slot `INVALID`
  and starts the previous `CONFIRMED` image. The application only counts as healthy when it calls
  `fg_boot_confirm()` (UDS data identifier `0xF1AB` shows whether it did).
* **The SVN fuses advance on confirmation, not on installation.** A faulty update can still be rolled
  back to the old image because the fuses never moved past it. The price is a window between "BCB says
  `CONFIRMED`" and "fuses burnt"; reconciliation closes it by repeating the burn at the next boot
  (the burn is idempotent).

## 7. The update procedure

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

The programming engine (`fg_prog`) is a small state machine; any error or session change returns it
to `IDLE`, and the fingerprint has to be written again before the next erase (one fingerprint per
attempt, so a log entry can never describe a different update).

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

**Target policy.** `fg_prog_select_target()` never picks the only `CONFIRMED` image:

| Persistent state | Update target |
|---|---|
| active slot `CONFIRMED` | the other slot (the normal A/B swap) |
| active slot only on trial or dead, other slot `CONFIRMED` | the active slot: the confirmed fallback survives |
| nothing `CONFIRMED` | the other slot: keep the active candidate |
| no active slot | the slot that is not `CONFIRMED` (A when none is) |

## 8. Why a power cut anywhere is safe

A successful 2128-byte update performs exactly **20 persistent operations**: 15 flash programs, 4 sector
erases and 1 fuse burn. Because RAM is lost with the power and flash and OTP change only through those
operations, cutting power inside or between them covers every distinguishable failure instant. The
order of the writes is the safety argument:

| # | Operation | If power is lost here |
|---|---|---|
| 1-2 | SecurityAccess counter record, then its clearing | The attempt counts (the counter is written before the key is compared); a torn record is ignored by its CRC. |
| 3 | BCB record: target slot `WRITING` | Torn: the old state stands and the old image still boots. Complete: the target is never bootable again until it is verified. |
| 4-7 | Four sector erases of the target | The target is already `WRITING`; whatever the erase left behind is never executed. The other slot boots. |
| 8-16 | Nine page programs (each read back and compared) | Same: a half-written image sits in a slot that is not bootable; a retry starts from the erase. |
| 17 | BCB record: target `PENDING`, active, trial 3 | **The commit.** Before it, the old image runs. After it, the new image is on trial. Nothing in between exists. |
| 18 | BCB record at boot: trial 3 to 2 | Torn: the old counter stands and nothing started. Complete: the image starts with its trial accounted for. |
| 19 | BCB record: `CONFIRMED` | Torn: still `PENDING`; the application confirms again after the next start. |
| 20 | SVN fuse burn | Not burnt: reconciliation repeats it at the next boot. Burnt: nothing to do. |

`tests/integration/test_update_power_loss.c` does not argue this; it checks it. For every one of the
20 operations and every way the silicon can be left by an interruption of that operation (7 variants
per erase, up to 17 per BCB record, 8 per page, 2 per fuse), it cuts the power, reboots, and requires:
the ECU runs either the old or the complete new software, never an unverified image, never a bricked
state, and it accepts a full re-flash afterwards. Second cuts during recovery and interrupted retries
are covered as well (see [VERIFICATION.md](VERIFICATION.md)).

## 9. SecurityAccess

`key = AES-128-CMAC(K_sa, 0x01 ‖ seed)`, computed inside the HSM. The counter of wrong keys lives in
the BCB: every `sendKey` first increments and persists it and only then compares, so cutting power
during a guess cannot refund the attempt. Three consecutive failures answer NRC `0x36` and start a
10 s lock-out (`0x37` for further seed requests) that restarts after every power-up that still finds
an exhausted counter. A seed is single use and dies with the session. A success clears the counter, so
an unlock costs two BCB records.

## 10. Footprint

Measured by `scripts/check_target_code.py`, clang `-Os`, objects only (no start-up code, no HAL
implementation, no linker garbage collection), the bootloader core in bytes of code plus constants:

| Module | Cortex-M3 |
|---|---:|
| Ed25519 verification | 4478 |
| SHA-512 | 2244 |
| SHA-256 | 1140 |
| AES-128-CMAC | 1222 |
| CRC-32 | 104 |
| ISO-TP | 2220 |
| UDS core | 2160 |
| Bootloader (services, DIDs, main loop) | 2567 |
| Boot manager | 602 |
| Image verification | 856 |
| Boot control block | 1120 |
| Programming engine | 1454 |
| SecurityAccess | 662 |
| **Total** | **20829** |

That leaves about 11.7 KiB of the 32 KiB bootloader region for vector table, clock and CAN driver, flash
driver and the HAL glue of a real board; the hygiene check fails above 24 KiB. RAM is the 1912-byte
`fg_bl_t`, plus stack. The deepest path is image verification, and the Ed25519 point arithmetic keeps
its field elements on the stack: with GCC's `-fstack-usage` on x86-64 the frames of `fg_img_verify`
(816 bytes), `fg_ed25519_verify` (2144) and `pt_add` (1280) add up to roughly 4.2 KiB, so a port should
reserve 6 KiB of stack for the bootloader.

## 11. Design decisions and trade-offs

* **Append-only log instead of a rewritten page.** Updating a single mutable structure in place is how
  ECUs get bricked by a brown-out. The log never modifies a written byte; the cost is a bounded scan
  at boot (two sectors, 128 records).
* **Whole-image verification at every boot.** The bootloader re-verifies the signature and the payload
  hash of the slot it starts, every time. That costs one SHA-256 pass over the slot and one Ed25519
  verification; in exchange there is no state, however corrupted, that makes the bootloader execute
  unauthenticated code.
* **A logical update window instead of physical addresses.** The tester addresses `0x10000000`; the
  bootloader decides which slot that is. A tester cannot overwrite the running image, the BCB or the
  bootloader, because it cannot name them.
* **Exact image size.** The signed header carries the payload length and the programming engine
  demands that the download is exactly header plus payload, so bytes appended behind a validly signed
  image are refused rather than silently ignored.
* **Verification order: cheap rejections first.** Magic, format, size, hardware id, key presence and
  revocation, signature, anti-rollback, and only then the payload hash. A forged image is refused after
  one signature check, before any large hash is computed.
* **Signing code is not in the target image.** Private-key operations exist only in the host tools;
  the build audit fails if `fg_ed25519_sign` or `fg_ed25519_pubkey` appear in the target objects.
