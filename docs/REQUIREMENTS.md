# FlashGuard requirements

Every requirement below is verified by at least one automated test. Tests carry the identifiers they
verify (`FG_TEST(fn, "REQ-UPD-006 REQ-UPD-007")` in C, `@pytest.mark.req("REQ-SYS-004")` in Python);
`scripts/check_traceability.py` fails the build when a requirement has no test or a test cites an
identifier that is not defined here, and generates [TRACEABILITY.md](TRACEABILITY.md).

The regulatory background is UN Regulation No. 156 (software update management system), UN Regulation
No. 155 / ISO/SAE 21434 (cybersecurity engineering), ISO 14229-1 (UDS) and ISO 15765-2 (ISO-TP). The
requirements are written for the bootloader and update stack in this repository, not as a claim of
certification: FlashGuard implements the technical measures those documents call for, in a form that
can be exercised without hardware.

"The bootloader" means `src/boot`, `src/proto`, `src/crypto` and the HAL interface they are written
against (`include/fg/fg_hal.h`). "The simulator" means everything in `sim/`.

## Image verification and access control (SEC)

| ID | Requirement |
|----|-------------|
| REQ-SEC-001 | The bootloader shall hand control to an image only after verifying, in this order: magic and format, size, hardware identifier, trust anchor present and not revoked, Ed25519 signature over the signed header, security version against the anti-rollback fuses, and the SHA-256 digest of the complete payload. The first failing check determines the verdict. Verification shall have no side effects. |
| REQ-SEC-002 | An image shall be accepted only if its hardware identifier matches the ECU and its key identifier names a provisioned trust anchor; the signature shall cover every header field, so neither can be altered after signing. |
| REQ-SEC-003 | Signing keys shall be rotatable: any provisioned trust anchor can sign, and a revoked anchor's images shall be refused while the remaining anchors keep working. |
| REQ-SEC-004 | The bootloader shall refuse an image whose security version (SVN) is lower than the value recorded in the one-time-programmable fuses; the fuses shall only be advanced when an image is confirmed, never at install time; a burn lost to a power cut shall be repeated at the next boot; anti-rollback takes precedence over availability. An SVN that the fuses cannot represent is malformed. |
| REQ-SEC-005 | Key revocation shall be recorded in OTP fuses and shall be honoured by the verification chain. |
| REQ-SEC-006 | The OTP security-version counter shall be monotonic, and a fuse burn interrupted by power loss shall leave every fuse either blown or intact. |
| REQ-SEC-007 | Reprogramming services (0x2E fingerprint, 0x31 routines, 0x34, 0x36, 0x37) shall require SecurityAccess (0x27). The key is `AES-128-CMAC(K, 0x01 \|\| seed)` computed inside the HSM; seeds are random, single-use and die with the diagnostic session; an unlocked server answers a seed request with a zero seed. |
| REQ-SEC-008 | The failed-attempt counter shall be persisted before the key is compared, so cutting the power cannot refund an attempt. After three consecutive failures the server shall answer NRC 0x36 and refuse new seeds with NRC 0x37 for 10 s; a power cycle shall not shorten the lock-out. |

| REQ-SEC-009 | The cryptographic primitives (SHA-256, SHA-512, CRC-32, AES-128-CMAC and Ed25519 verification) shall agree with independent implementations (OpenSSL, hashlib, zlib) on published test vectors, on boundary lengths and on seeded random inputs, and shall reject every malleated or malformed signature. |

## Update protocol, boot control block and flash safety (UPD)

| ID | Requirement |
|----|-------------|
| REQ-UPD-001 | The boot control block (BCB) shall be an append-only log of 64-byte records with a documented layout (magic, sequence, active slot, slot states, trial counter, SecurityAccess failures, versions, SVNs, 16-byte fingerprint, CRC-32); a blank flash shall load as the factory default and encoding shall round-trip every field. |
| REQ-UPD-002 | A record shall be accepted only if its magic, CRC-32 and content are valid: every single-bit corruption shall be detected, and blank, zero or CRC-valid-but-impossible records shall be rejected. |
| REQ-UPD-003 | Records shall be appended to blank slots in order and never rewritten; when a sector is full the other sector shall be erased and used, so the newest valid record survives every rollover; sequence numbers shall wrap modulo 2^32; wear shall be spread over both sectors. |
| REQ-UPD-004 | If the newest record is damaged the loader shall fall back to its valid predecessor; a torn slot shall be skipped and never reused. |
| REQ-UPD-005 | Appending a record, with or without a sector rollover, shall be atomic: a power cut at any point of any flash operation leaves either the old or the new state, never a mixture. |
| REQ-UPD-006 | A tester shall be able to reprogram the ECU with the standard UDS sequence: programming session, SecurityAccess, fingerprint (0x2E F15A), erase (0x31 FF00), RequestDownload (0x34), TransferData (0x36), RequestTransferExit (0x37), verify and commit (0x31 FF01), ECUReset (0x11). |
| REQ-UPD-007 | A committed image shall be started on trial, shall become permanent only when the application confirms itself, and the SVN fuses shall then be advanced. |
| REQ-UPD-008 | An update shall never overwrite the only CONFIRMED image: the target is the other slot when the active slot is confirmed, otherwise the active slot, and slots shall alternate between updates. |
| REQ-UPD-009 | The bootloader, the BCB and the running image shall not be addressable by a tester: download addresses refer to an update window that the bootloader maps onto the target slot only, and writes to the protected region shall be rejected by the flash model. |
| REQ-UPD-010 | The download shall follow the protocol rules: services only in their order, the RequestDownload address shall be the window base and the length within the slot, block sequence counters start at 1 and wrap, an idempotent retransmission is acknowledged and programmed once, any other counter is refused (NRC 0x73), and every programmed page is read back. |
| REQ-UPD-011 | Verify-and-commit shall refuse an image whose size does not equal the signed size exactly (no bytes behind the signed image, none missing) and shall report the verification result (DID F1A3). A refused image shall leave its slot unbootable. |
| REQ-UPD-012 | An abandoned update (session change, S3 expiry, vanished tester, lost frames, a repeated programming-session request) shall never affect the running image, shall be abandoned cleanly and shall be restartable in the same session. |

## Boot manager (BOOT)

| ID | Requirement |
|----|-------------|
| REQ-BOOT-001 | At reset the boot manager shall start the active image if it verifies, shall choose and record a slot on first boot, and a blank ECU shall stay in the bootloader. |
| REQ-BOOT-002 | A request from the application to enter programming shall keep the bootloader active even when a valid application exists. |
| REQ-BOOT-003 | A trial boot shall be persisted before control is handed over; if it cannot be persisted, no image shall run. |
| REQ-BOOT-004 | A pending image shall get a bounded number of trial boots; a crashing, hanging (watchdog) or never-confirming image, or one that fails verification, shall be given up and the previous confirmed image restarted. |
| REQ-BOOT-005 | Confirmation shall make the image permanent, advance the fuses, be idempotent, and be refused when nothing is pending. |
| REQ-BOOT-006 | A confirmed image in the other slot shall take over when the active slot no longer verifies. |
| REQ-BOOT-007 | Without a tester the bootloader shall start the application after an idle period. |

## Power-loss safety (PWR)

| ID | Requirement |
|----|-------------|
| REQ-PWR-001 | Boot selection, rollback, trial counting, confirmation and fuse reconciliation shall survive a power cut at any persistent operation, and no cut shall cause an unverified image to run (the simulator's safety oracle re-verifies every hand-over independently). |
| REQ-PWR-002 | An ECU without any valid software (a cut at the worst moment, or a blank unit) shall stay in its bootloader and accept a complete new update. |
| REQ-PWR-003 | For a complete update, a power cut at every persistent operation (erase, program, fuse) and every distinguishable tear of that operation shall leave the ECU running the old or the new software, never bricked, and shall allow a full re-flash. |
| REQ-PWR-004 | A second power cut during the recovery from the first, and a cut during the retry of an interrupted update, shall be survived as well. |

## UDS server (UDS)

| ID | Requirement |
|----|-------------|
| REQ-UDS-001 | Negative responses shall be evaluated in a fixed order: service supported (0x11), supported in the session (0x7F), sub-function supported (0x12), supported in the session (0x7E), message length (0x13), security (0x33), then the handler. |
| REQ-UDS-002 | DiagnosticSessionControl shall support the default and programming sessions (the application also the extended session), reject others, and programming services shall exist only in the programming session. |
| REQ-UDS-003 | The S3 timer (5 s) shall return a silent session to the default session; a session change or timeout shall relock security. |
| REQ-UDS-004 | TesterPresent shall keep the session alive. |
| REQ-UDS-005 | The suppressPosRspMsgIndicationBit shall suppress positive responses and nothing else. |
| REQ-UDS-006 | A long-running service shall answer NRC 0x78 (response pending) every P2* minus 500 ms and finish with its real response, positive or negative; while busy, further requests shall be answered with NRC 0x21. |
| REQ-UDS-007 | Responses shall be delivered in order under transport back-pressure, and oversized payloads shall be clipped rather than overflow. |
| REQ-UDS-008 | The identification and state data identifiers (F180, F186, F189, F15A, F1A0..F1AB) shall report the true state of the bootloader and the application, during and after an update. |
| REQ-UDS-009 | ECUReset shall be answered before the reset happens (and not at all with the suppress bit), and the reset shall wait until the response has left the transmit mailboxes. |
| REQ-UDS-010 | Functionally addressed requests (CAN id 0x7DF) shall be answered only when positive; supported services answer, unsupported services and out-of-range requests stay silent, and only single frames are accepted. |

## ISO-TP (TP)

| ID | Requirement |
|----|-------------|
| REQ-TP-001 | A single frame shall be delivered to the application with its exact length. |
| REQ-TP-002 | Malformed single frames (length zero, length beyond the frame, wrong DLC) shall be rejected. |
| REQ-TP-003 | Functionally addressed single frames shall be accepted without disturbing a physical reception in progress; functional first frames shall be ignored. |
| REQ-TP-004 | Multi-frame messages shall be received with a flow-control frame after the first frame and every consecutive frame placed in order. |
| REQ-TP-005 | The configured block size shall trigger flow control after every block. |
| REQ-TP-006 | A wrong sequence number shall abort the reception. |
| REQ-TP-007 | A missing consecutive frame shall abort the reception after the N_Cr timeout (1 s). |
| REQ-TP-008 | A message longer than the buffer shall be answered with flow status overflow. |
| REQ-TP-009 | A new first frame or single frame shall preempt a reception in progress. |
| REQ-TP-010 | A busy CAN controller shall not lose frames: transmission is retried and eventually times out. |
| REQ-TP-011 | Single-frame transmission shall check its arguments and, unpadded, carry the exact length. |
| REQ-TP-012 | Multi-frame transmission shall wait for flow control and the sequence numbers shall wrap after fifteen. |
| REQ-TP-013 | A flow-control block size shall make the sender wait for a new flow control after every block. |
| REQ-TP-014 | The separation time (STmin, both millisecond and 100-microsecond encodings) shall be honoured. |
| REQ-TP-015 | Flow status WAIT, overflow and reserved values shall be handled as the standard requires. |
| REQ-TP-016 | Transmission and reception shall work at the same time. |
| REQ-TP-017 | Messages of every length and flow-control parameter set shall survive a loop-back unchanged. |
| REQ-TP-018 | Frames whose DLC is too short for what they announce shall be rejected and counted as malformed: a first frame that does not fill the CAN frame (no flow control, no buffer claimed), a consecutive frame shorter than the bytes still owed (the reception is abandoned) and a clear-to-send flow-control frame without block size and STmin (reported, the sender keeps waiting). |

## Simulator fidelity (SIM)

The simulator is the evidence base of every other test, so it is itself tested against independent
models and against the physical rules it claims to enforce.

| ID | Requirement |
|----|-------------|
| REQ-SIM-001 | The flash model shall erase to 0xFF, program and read back, and advance the clock by the modelled operation times. |
| REQ-SIM-002 | The flash model shall enforce NOR rules: program only blank 8-byte words, alignment, sector erase, and an immutable protected region; violations are counted. |
| REQ-SIM-003 | An interrupted erase, program or fuse burn shall leave exactly the documented partial state for every tear variant. |
| REQ-SIM-004 | Fault injection shall be deterministic and every persistent operation shall be numbered and logged; the persistent state can be cloned. |
| REQ-SIM-005 | The duration of a CAN frame shall equal an independently computed bit-stuffed length. |
| REQ-SIM-006 | Frames shall be sent back to back at the exact bit time and the lowest identifier shall win arbitration. |
| REQ-SIM-007 | A corrupted frame shall be retransmitted; receiver frame loss, mailbox exhaustion and FIFO overrun shall be injectable and counted. |
| REQ-SIM-008 | Every frame on the virtual bus shall be logged in the `candump -L` format with its end-of-frame timestamp. |

## System integration with independent tools (SYS)

| ID | Requirement |
|----|-------------|
| REQ-SYS-001 | The ECU shall interoperate with independent implementations of the transport and diagnostic stack (python-can, can-isotp, udsoncan): identification, multi-frame responses, negative responses, functional addressing and session timers. |
| REQ-SYS-002 | The image format shall be implementable from its specification alone: an independent implementation (Python on OpenSSL) shall build byte-identical images, and shall reach the same verdict as the bootloader's verification chain for every damaged or foreign image. |
| REQ-SYS-003 | The real-time simulator shall expose its bus and a control channel (power, status, operation log, power-cut, bus-fault and frame-loss injection) and shall write a candump log that agrees with what a second bus node observed. |
| REQ-SYS-004 | An independent tester shall be able to update, refuse, roll back and unlock the real-time ECU end to end, in real time, with every outcome (including refusals and trial-boot rollback) verified through the diagnostic interface. |
| REQ-SYS-005 | The command-line tester shall report every usage error (unreadable image, malformed key, fingerprint or cut specification, unreachable bus) as one line on stderr with exit status 2 and never as a stack trace; a refusal by the ECU shall exit with status 1 and name the reason, an injected power cut with status 3, and `--json` output shall be machine readable. |

## Portability of the target code (POR)

The bootloader has to run on a microcontroller that nobody here owns, so its portability is checked
the only way possible without one: it is compiled for the real instruction sets, and the objects are
audited. The checks live in `scripts/check_target_code.py`; `tests/hygiene` runs them and also proves
that each rule fails on a copy of the sources with exactly one violation injected.

| ID | Requirement |
|----|-------------|
| REQ-POR-001 | The bootloader shall be freestanding ISO C11: it shall include only `<stdint.h>`, `<stddef.h>`, `<stdbool.h>`, `<string.h>` and `<limits.h>`, and shall use no dynamic allocation, standard I/O, process control, clock, random-number, `setjmp`, `errno`, string-terminator or floating-point facility. Every public header shall compile on its own and twice in one translation unit. |
| REQ-POR-002 | The bootloader shall build without a warning (the project warning set, `-Werror`, `-ffreestanding -Os`) for Cortex-M0+, Cortex-M3, Cortex-M4, Cortex-M33 and RV32IMC, and the objects shall reference nothing but `memcpy`, `memmove`, `memset`, `memcmp` and the compiler's own arithmetic and aligned-copy helpers. |
| REQ-POR-003 | The bootloader shall own no writable static storage (all state lives in caller-provided contexts, so it is reentrant) and shall contain no code that handles a signing key: signing and key generation exist only in host tools. |
| REQ-POR-004 | The portable core (crypto, ISO-TP, UDS and boot logic) shall need at most 24 KiB of code and constants on Cortex-M3, leaving at least 8 KiB of the 32 KiB bootloader region for the board support code. |
