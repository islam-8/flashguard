# Security design

FlashGuard is a reference implementation of the ECU side of a secure software-update path. This page
states what it protects, against whom, by which mechanism, where the evidence is, and, just as important,
what it does not do.

It is a portfolio project, not a certified product. The mapping to UN R155/R156 and ISO/SAE 21434 below
shows which mechanism addresses which concern; it is not a conformity claim.

## 1. Test keys are public

Every key in this repository is a **TEST-ONLY** key, and every one of them can be derived by anyone:

| Key | Derivation |
|---|---|
| Image signing keys 0, 1, 2 (Ed25519) | seed = SHA-256 of the ASCII text `flashguard-test-signing-key-<id>` |
| SecurityAccess key (AES-128) | the first 16 bytes of SHA-256 of `flashguard-test-hsm-key` |

This is deliberate: the tests and the demo must run on any machine with no secret material, and
the repository must be safe to publish. It also means that **nothing built from this tree is secure
as it stands**. A product needs its own trust anchors (generated and kept in an HSM or an offline signing
service), its own SecurityAccess key in the ECU's HSM, and a signing service that is not a command-line
tool on a laptop. Key id 3 is used in the tests as a key the bootloader does not know.

## 2. Assets and trust anchors

| Asset | Where it lives | Why it matters |
|---|---|---|
| The bootloader | write-protected flash (the first 32 KiB) | root of trust: it decides what runs |
| Ed25519 public keys (trust anchors) | table next to the bootloader, indexed by `key_id` | which signatures are believed |
| Revocation mask | 8 OTP fuses | which of those keys are no longer believed |
| Security version (SVN) | 256 OTP fuses as a thermometer code | the floor under which no image may fall |
| SecurityAccess key | HSM key slot, never in RAM; the HAL offers `hsm_cmac()` only | who may start reprogramming |
| Boot control block | two flash sectors, append-only log | slot states, trial counter, attempt counter |
| Image signing keys (private) | **not on the ECU, not in the bootloader image** | the ability to create valid software |

## 3. Threat model

Adversaries considered, strongest assumption first:

| # | Adversary | Capability |
|---|---|---|
| A1 | Remote attacker | Can send arbitrary CAN frames to the ECU (compromised gateway, telematics unit or OBD tool). Cannot touch hardware. |
| A2 | Legitimate workshop tester, malicious or sloppy | Holds the SecurityAccess key and can run the whole procedure. Supplies an image that is damaged, foreign, old or forged. |
| A3 | Downgrade attacker | Holds *validly signed* old software with a known vulnerability. |
| A4 | Interruption | Cuts power or corrupts the bus at the worst moment, by accident (a battery disconnect in a workshop) or by intent. |
| A5 | Key compromise | A signing key leaks or an employee goes rogue. |
| A6 | Brute force | Guesses the SecurityAccess key, with or without power cycles. |

Not considered: invasive attacks on the silicon (probing, decapping), voltage or clock glitching, side
channels against the HSM, reading the flash through a debug port, and attackers who can already
reprogram the protected bootloader region. Those need hardware measures (debug lock, read-out protection,
glitch detection) that belong to the chip and the board, not to this layer.

## 4. Mechanisms and where they are checked

| Threat | Mechanism | Evidence |
|---|---|---|
| A1: install unsigned or modified software | Every boot and every update verifies an Ed25519 signature over a header that commits to the payload's SHA-256; nothing is executed that has not passed in this boot | `tests/unit/test_image.c`; 286 images (36 hand-built, 250 randomly damaged) judged identically by the C verifier and an independent Python reference (`tests/crosscheck`); mutants M08, M09 |
| A1: write outside the update window | The tester names a logical window address, never a physical one: the running image, the boot control block and the bootloader cannot be addressed, and the flash model rejects writes to the protected region | `test_bl_update_rules.c` (`test_the_download_procedure_enforces_its_order_and_parameters`); `test_sim_flash.c` (`test_protected_region_cannot_be_modified`) |
| A1: append unsigned bytes behind a signed image | The download must be exactly `128 + image_size` bytes | mutant M04; `test_flash_flow.c` |
| A2: wrong hardware | `hw_id` is signed and compared | mutant M07 |
| A2: damaged or foreign image | magic, format, flags, size, key, signature, hash; the ECU names the reason in DID `F1A3` | `tests/system/test_ota_refusals.py` (10 cases over the wire) |
| A3: downgrade | Anti-rollback fuses: an image whose SVN is below the fuse count is refused | `test_image.c`, mutant M06 |
| A3: a security fix that is never reached | The fuses advance on **confirmation**, so the fix is final after one good boot | `test_boot_manager.c`, mutants M12, M13 |
| A4: interruption of an update | Atomic commit record, target taken out of service before the first erase, every erase, program and fuse burn tear-tested | `test_update_power_loss.c`: 204 single cuts, a double-fault and a retry campaign; mutants M13, M14, M15, M20 |
| A4: a new image that crashes or hangs | Trial boots (3), then automatic rollback to the previous confirmed image | `tests/system/test_trial_boot.py`; mutant M12 |
| A4: the only good image overwritten | The update target is never the only `CONFIRMED` image | `fg_prog_select_target`; mutant M02 |
| A5: leaked signing key | Revocation mask in fuses: a revoked key is refused even with a perfect signature | `test_image.c`; mutant M10 |
| A6: guess the access key | 16-byte random seed per attempt, single use; the failure counter is persisted **before** the comparison and survives power cycles; 3 failures lock the service for 10 s | `test_bl_security.c`, `tests/system/test_security_access.py`; mutants M16 to M19 |

The mutation column refers to [VERIFICATION.md](VERIFICATION.md): each mutant deletes one of these
protections from the source, and the suite must notice.

Two principles run through the table:

* **Defence in depth.** SecurityAccess is access control for the programming session. It is not what makes
  an image trustworthy: a tester that holds the access key still cannot install an image the bootloader
  would not have signed. Conversely, a perfect image is not accepted without the unlock.
* **Fail closed.** Any error in the middle of a procedure abandons it and the slot stays out of service.
  There is no "try to boot it anyway".

## 5. Mapping to the regulations

| Regulation | Concern | Mechanism |
|---|---|---|
| UN R156 7.2.1.1 | The authenticity and integrity of software updates are protected to reasonably prevent compromise, including protection against invalid updates | Ed25519-signed images, SHA-256 payload hash, verification at install and again at every boot |
| UN R156 7.2.1.2 (software identification) | Software versions are uniquely identifiable, readable through a standard electronic interface and protected against unauthorised modification | Signed version and security version in the image header, versions kept in the boot control block and readable over UDS ([PROTOCOLS.md](PROTOCOLS.md) lists the identifiers), security version enforced by fuses. The RXSWIN is a vehicle-level identifier; the ECU supplies the version it is built from |
| UN R156 7.2.2.1.1 (over-the-air updates) | The vehicle can restore the previous version, or reach a safe state, after a failed or interrupted update | A/B slots, trial boots, automatic rollback, survival of a power cut at 204 single-fault points and 108 double-fault points (17 first cuts, each followed by a second cut inside the recovery) |
| UN R156 7.2.2.1.2 (over-the-air updates) | An update starts only when there is enough power to finish it, including the recovery | A vehicle-level policy (gateway, battery management). The ECU's share is that no cut at any point leaves it unable to recover |
| UN R155 Annex 5, Part A, threats 12 and 13 | 12: misuse or compromise of update procedures (over the air, local, software manipulated before the update, compromised provider keys); 13: denial of legitimate updates | The table above. Denial of service on the bus is a stated limit (section 8) |
| ISO/SAE 21434 clauses 10, 12 and 13 | Product development, production, operations and maintenance | Freestanding bounded code checked by `scripts/check_target_code.py`, no signing code on the target, provisioning of trust anchors and revocation, the update path in the field |
| ISO 14229-1 services `0x27` and `0x34` to `0x37` | Authenticated diagnostic access to reprogramming | SecurityAccess with a lock-out, conformant negative-response handling |

The clause numbers refer to the published texts of UN Regulations No. 155 and No. 156 and to
ISO/SAE 21434:2021; they were checked against those texts, but regulations are amended, so check the
current revision before quoting them.

## 6. SecurityAccess in detail

`key = AES-128-CMAC(K_sa, 0x01 ‖ seed)` over a 16-byte seed from the true random number generator.

* The comparison (`fg_ct_equal`) examines every byte and accumulates the differences with OR, so its
  run time in the C source does not depend on where the first mismatch is. The build does not prove that the
  compiler keeps that property; on a real target it is a point for the assembly review.
* The attempt counter lives in the boot control block. On `sendKey` it is incremented and written **first**
  and compared **afterwards**, so there is no instant at which power can be removed to get a free guess.
* A seed is single use and dies with the session and with any wrong key.
* The third consecutive failure answers `0x36` and starts a 10 s lock-out; a request for a seed during it
  answers `0x37`. A reset does not shorten it: the counter is read from flash at power-up and, if it is
  exhausted, the 10 s start again. When the delay has passed, exactly one more attempt is granted before the
  next lock-out.
* A success clears the counter; a seed request while unlocked returns a zero seed.

An unlock costs two 64-byte boot control block records (the counter goes up, then back to zero). The log
holds 128 records in two 4 KiB sectors and a rollover erases only the superseded sector, so each sector is
erased once per 128 records written. At a conservative 10,000 erase cycles per sector that is about 1.3
million records, or some 640,000 unlocks if nothing else used the log. Updates and trial boots write to the
same log, so the real budget is shared, but the attempt counter is not what wears the part out.

## 7. Anti-rollback and key revocation

* The **software version** (`1.2.0`) tells people what is installed. The **security version** (SVN, an
  integer up to 255) is what the fuses enforce. Bumping the SVN is a deliberate act of the release process, for
  fixes of security-relevant defects; ordinary releases keep it.
* The SVN is a thermometer code in OTP: burning bit *n* means "SVN *n* reached". It cannot go down
  and a half-finished burn is a valid, smaller number.
* The fuses advance when an image is **confirmed**, not when it is installed. A bad image can therefore
  always be rolled back to the previous one: the fuses never passed it. At every boot the manager burns up to
  the highest SVN of any confirmed slot, which repairs a cut between "logged as confirmed" and "fuse burnt"
  (mutant M13 breaks exactly this ordering and is caught).
* The cost of this choice: during the window between install and confirmation, an attacker who can force
  a rollback gets the old, vulnerable image back. That window is bounded by the trial count, and the
  alternative (burning at install) would turn every crashing update into a brick.
* A compromised key is revoked by burning its bit in the revocation mask. Images signed by it are
  refused from then on, including the one that may already sit in a slot (`KEY_REVOKED` is a verification
  failure at boot as well). The reaction to a compromise is then: revoke, re-sign the current release with a
  different key and ship it.

## 8. Limits and non-goals

* **The bootloader is not updatable over UDS.** That is a design decision: it keeps the root of trust
  immutable. A field-updatable bootloader needs its own signed, dual-bank, anti-rollback scheme.
* **No confidentiality.** Images are signed, not encrypted. Protecting the intellectual property of the
  firmware needs an encrypted image format and a key hierarchy.
* **No single point of signing trust is removed:** one valid signature suffices. Dual control (two
  signatures) or a transparency log is a possible extension; the header has the room for it.
* **No authentication on the CAN bus.** UDS over CAN is as open as the bus. The mechanisms above make that
  safe for the update path; they do nothing for other services (SecOC is a different layer).
* **The HSM and OTP are models.** The behaviour that matters (non-exportable key, monotonic fuses, torn
  burns) is modelled and tested, but a real part has its own errata, timing and attack surface.
* **The application is trusted to confirm.** A malicious but correctly signed image that confirms itself and
  then misbehaves is a software quality problem that signing cannot solve.
* **Denial of service.** An attacker who can transmit on the bus can lock the update service for 10 s at a
  time by sending wrong keys. That is the price of the lock-out, accepted in ISO 14229 practice, and it does
  not touch the running software.
* **Side channels.** Image verification works only on public data. The key comparison is written in constant-time
  style (section 6) and the key itself never leaves the HSM model. Nothing else is claimed.

## 9. Reporting a vulnerability

Please open a private security advisory on the repository's host rather than a public issue, and include
the commit, the command that reproduces the problem and, if you can, a failing test. The most useful reports
are of the form "this input makes the bootloader execute an image that `fg_img_verify` should have rejected"
or "this cut point leaves the ECU unable to start any image": both have a test to extend in
`tests/unit/test_image.c` or `tests/integration/test_update_power_loss.c`.
