# Protocols and formats

Everything that crosses a boundary in FlashGuard: CAN and ISO-TP framing, the UDS services the
bootloader serves, the firmware image format, the SecurityAccess algorithm, and the control channel of
the real-time simulator. All multi-byte fields are big-endian on the UDS side and little-endian inside
the image header and the boot control block, as marked.

## 1. CAN and ISO-TP (ISO 15765-2)

Classic CAN, 11-bit identifiers, 8-byte frames, normal addressing.

| Identifier | Direction | Use |
|---|---|---|
| `0x7E0` | tester to ECU | physical request |
| `0x7DF` | tester to all ECUs | functional request (single frames only) |
| `0x7E8` | ECU to tester | response |

The ECU transmits every frame padded to 8 bytes with `0xAA`. It advertises `BS = 0` (no block
limit) and `STmin = 0` in its flow-control frames. `N_Bs` and `N_Cr` are 1000 ms. The receive and
transmit state machines are independent, so a response can be segmented while the next request is
arriving.

| PCI byte | Frame | Contents |
|---|---|---|
| `0x0L` | Single frame | `L` data bytes (1..7) |
| `0x1H LL` | First frame | 12-bit total length, then 6 data bytes |
| `0x2N` | Consecutive frame | sequence number `N` (1..15, then 0), 7 data bytes |
| `0x30 BS ST` | Flow control, clear to send | block size, separation time |
| `0x31` / `0x32` | Flow control, wait / overflow | |

Both state machines report every protocol error to the layer above and abandon the message: the timeouts
`N_Bs`, `N_Cr` and `N_As`, a consecutive frame with the wrong sequence number, a first or single frame in the
middle of a reception, an announced length above the buffer, an overflow report, too many WAIT flow controls
or a reserved flow status from the peer, and a PDU shorter than its PCI announces. A functionally addressed request is accepted only as a single frame.

## 2. UDS (ISO 14229-1)

### Sessions and timers

| Session | Id | Entered by |
|---|---|---|
| default | `0x01` | power-up, or S3 expiry |
| programming | `0x02` | `10 02`; the bootloader also starts in it when the application asked to stay |
| extended | `0x03` | application only |

`P2 = 50 ms`, `P2* = 5000 ms` (an extended response time is announced with NRC `0x78`), `S3 = 5 s`:
a non-default session falls back to the default session when no request arrives for S3 (TesterPresent
`3E 00` refreshes it). Changing session discards the SecurityAccess state and any outstanding seed, and
leaving the programming session abandons a running update. A *repeated* request for the session that
is already active means "start over": the update is abandoned and security access must be granted again.

### Services of the bootloader

| SID | Service | Sessions | Needs unlock | Request length |
|---|---|---|---|---:|
| `0x10` | DiagnosticSessionControl | all | no | 2 |
| `0x11` | ECUReset (`01` hard reset, `03` soft reset) | default, programming | no | 2 |
| `0x22` | ReadDataByIdentifier | default, programming | no | 3 |
| `0x27` | SecurityAccess (`11`/`12`) | programming | no | 2 or 18 |
| `0x2E` | WriteDataByIdentifier (`F15A` only) | programming | **yes** | 19 |
| `0x31` | RoutineControl (`01` start) | programming | **yes** | 4 |
| `0x34` | RequestDownload | programming | **yes** | 11 |
| `0x36` | TransferData | programming | **yes** | 3 to 1026 |
| `0x37` | RequestTransferExit | programming | **yes** | 1 |
| `0x3E` | TesterPresent | all | no | 2 |

The application model answers `0x10`, `0x11`, `0x22`, `0x28` (communication control), `0x3E` and `0x85`
(DTC setting) so that the whole procedure of a real flash tool, which begins in the application, can be
run.

### Negative-response evaluation order

The UDS core evaluates a request in one fixed order, the precedence commonly used by UDS servers, so the
response never depends on which check a handler happens to make first. ISO 14229-1 defines the individual
codes and the server response rules; the standard's text is not part of this repository and no conformance
tool was run against this order (see [VERIFICATION.md](VERIFICATION.md) section 10):

1. unknown service: `0x11`
2. service not supported in the active session: `0x7F`
3. unknown sub-function: `0x12`
4. sub-function not supported in the active session: `0x7E`
5. wrong request length: `0x13`
6. security access not granted: `0x33`
7. the handler: `0x22`, `0x24`, `0x31`, `0x72`, `0x73`, `0x70`, ...

`suppressPosRspMsgIndicationBit` is honoured. A functionally addressed request never receives the negative
responses `0x11`, `0x12`, `0x31`, `0x7E` and `0x7F` (the server response implementation rules of ISO 14229-1), so a broadcast does not make every
ECU on the bus answer "not supported". While a long routine runs, a physical request gets `0x21` (busy,
repeat) except TesterPresent, which is answered as usual and keeps the session alive; functional requests
are ignored. A request that arrives before the previous response has left the ECU is dropped and counted.

### Data identifiers

| DID | Bytes | Meaning | Bootloader | Application |
|---|---:|---|:---:|:---:|
| `F180` | 8 | bootloader identification, ASCII `FGBL-1.0` | yes | NRC `31` |
| `F186` | 1 | active diagnostic session | yes | yes |
| `F189` | 4 | version of the active slot (`major<<24 | minor<<16 | patch`) | yes | yes |
| `F15A` | 16 | tester fingerprint (write: needs unlock; read: the one written for the current attempt, else that of the running image) | yes | NRC `31` |
| `F1A0` | 1 | active slot (`0` A, `1` B, `0xFF` none) | yes | yes |
| `F1A1` | 2 | state of slots A and B (0 empty, 1 writing, 2 pending, 3 confirmed, 4 invalid) | yes | yes |
| `F1A2` | 4 | anti-rollback fuse count (SVN) | yes | NRC `31` |
| `F1A3` | 1 | result of the last image verification (table below) | yes | NRC `31` |
| `F1A4` | 1 | trial boots left of a pending image | yes | yes |
| `F1A5` | 4 | boot control block sequence number | yes | NRC `31` |
| `F1A6` | 8 | versions of slot A and B | yes | NRC `31` |
| `F1A7` | 8 | SVNs of slot A and B | yes | NRC `31` |
| `F1A8` | 1 | SecurityAccess failure counter | yes | NRC `31` |
| `F1A9` | 1 | programming engine state (0 idle, 1 erasing, 2 erased, 3 downloading, 4 downloaded, 5 verifying, 6 committed) | yes | NRC `31` |
| `F1AA` | 4 | mask of revoked signing keys | yes | NRC `31` |
| `F1AB` | 1 | the application has confirmed itself | NRC `31` | yes |

Verification results (DID `F1A3`, and the `verdict` of `fg_imgtool info`):

| Value | Name | Meaning |
|---:|---|---|
| 0 | `OK` | the image is accepted |
| 1 | `BAD_MAGIC` | not a FlashGuard image |
| 2 | `BAD_FORMAT` | unknown format version, non-zero flags or reserved field, or an SVN the fuses cannot record (above 255) |
| 3 | `BAD_SIZE` | payload larger than the slot, or not exactly the announced length |
| 4 | `HW_MISMATCH` | built for other hardware |
| 5 | `UNKNOWN_KEY` | `key_id` names no trust anchor |
| 6 | `KEY_REVOKED` | the signing key has been revoked in the fuses |
| 7 | `BAD_SIGNATURE` | Ed25519 verification failed |
| 8 | `ROLLBACK` | SVN below the anti-rollback fuses |
| 9 | `BAD_HASH` | payload does not match the signed digest |
| 10 | `FLASH_ERROR` | the flash could not be read |

### SecurityAccess (`0x27`)

```
tester                                     ECU (HSM holds K)
  27 11                 ------------->     seed = 16 random bytes (single use)
                        <-------------     67 11 seed
  key = AES-128-CMAC(K, 01 || seed)
  27 12 key             ------------->     the failure counter is incremented AND written to flash,
                                           only then is the key compared
                        <-------------     67 12            granted; the counter is cleared
                        <-------------     7F 27 35         wrong key (the seed is dead)
                        <-------------     7F 27 36         third failure: lock-out starts (10 s)
  27 11 during lock-out ------------->     7F 27 37
  27 11 when unlocked   ------------->     67 11 00 .. 00   zero seed
  27 12 without a seed  ------------->     7F 27 24
```

The lock-out restarts after a power cycle that finds the counter exhausted, so a reset is not a way
around it, and it ends only after 10 s of uptime.

### The update messages

| Step | Request | Positive response |
|---|---|---|
| fingerprint | `2E F1 5A` + 16 bytes | `6E F1 5A` |
| erase the target | `31 01 FF 00` | `71 01 FF 00` (after `7F 31 78` while it works) |
| announce the image | `34 00 44` + address `10000000` + length (4 bytes each) | `74 20` + maximum block length (2 bytes: 1026) |
| data | `36` + block sequence counter + up to 1024 bytes | `76` + block sequence counter |
| end of data | `37` | `77` |
| verify and commit | `31 01 FF 01` | `71 01 FF 01`, or NRC `72` with the reason in DID `F1A3` |
| restart | `11 01` | `51 01`, then the reset |

Rules the bootloader enforces on the download: the address must be the update window base and the
length must fit the slot; blocks are numbered from 1 and wrap; every block except the last must be a
multiple of 8 bytes (the flash programming word); the last block is accepted again with the same
number, so a lost response does not break a transfer; the data must add up to exactly the announced
length; and `FF01` refuses an image whose header and payload do not total exactly that length.

## 3. Firmware image format (FGIMG v1)

| Offset | Size | Field | Notes |
|---:|---:|---|---|
| 0 | 4 | magic | `FGIM` |
| 4 | 2 | format version | `1` |
| 6 | 2 | key id | index of the trust anchor |
| 8 | 4 | image size | payload bytes behind the header |
| 12 | 4 | version | `major<<24 | minor<<16 | patch` |
| 16 | 4 | SVN | security version number, at most 255 |
| 20 | 4 | hardware id | `0xF6A0D001` in the tests |
| 24 | 4 | flags | must be 0 |
| 28 | 4 | reserved | must be 0 |
| 32 | 32 | SHA-256 of the payload | |
| 64 | 64 | Ed25519 signature | over `"FGIMG-v1" ‖ header[0..64)` |
| 128 | N | payload | |

Little-endian. The signature covers the first 64 bytes of the header, which include the digest, so it
commits to the payload without the bootloader having to hash anything before the cheap checks. The
context string `FGIMG-v1` separates these signatures from any other use of the same key.

**Verification chain**, in the order the bootloader applies it (cheap rejections first, the payload
hash last): magic, format version, flags and reserved fields and SVN range, payload size against the
slot, hardware id, key present, key not revoked, signature, SVN against the fuses, payload SHA-256.
The programming engine adds one rule after a successful chain: the number of bytes downloaded must
equal `128 + image_size`.

`fg_imgtool` builds, signs and inspects images; `info` runs the file through the bootloader's own
verification code:

```
fg_imgtool build --key-id 1 --version 0x01010000 --svn 2 --payload-size 2000 -o v2.fgimg
fg_imgtool info v2.fgimg --otp-svn 1 --revoked-keys 0
fg_imgtool sign --payload app.bin --key-id 1 --version 0x01010000 --svn 2 -o app.fgimg
```

`tools/fgimage.py` is an independent implementation on OpenSSL. `tests/crosscheck` requires it to build
byte-identical images and to return the same verdict as the C chain for 36 hand-picked and 250 random
damages.

## 4. Boot control block

Layout and commit rules are in [ARCHITECTURE.md](ARCHITECTURE.md) section 5. All fields are little-endian.

## 5. Real-time simulator: gateway and control channel

`fg_ecu_sim --socket PATH` listens on a Unix stream socket and prints `ready` on stdout when it
does. Up to five clients and the ECU node share one bus; every frame goes to every other node, after the
time the frame occupies on the wire, and into the `candump -L` log (`(sec.usec) vcan0 ID#DATA`, stamped at
the end of the frame). Everything on the socket is a 24-byte little-endian record, `<BBHIQ8s`:

| Field | Type | Frame record | Control record |
|---|---|---|---|
| `type` | u8 | 1 | 2 request, 3 reply or event |
| `code` | u8 | data length (DLC) | command number, or event number (`0x80`: power cut delivered) |
| reserved | u16 | 0 | 0 |
| `id` | u32 | CAN identifier | argument of a request, result of a reply |
| timestamp | u64 | bus time in µs | bus time in µs |
| `data` | 8 bytes | frame data | argument or result bytes |

| Command | Name | Arguments and reply |
|---:|---|---|
| 1 | POWER_OFF | |
| 2 | POWER_ON | |
| 3 | POWER_CYCLE | |
| 4 | STATUS | reply id = operation counter; data: mode (0 off, 1 bootloader, 2 application, 3 dead), boots (le16), violations, running slot (`0xFF` none), OTP SVN |
| 5 | ARM_CUT | id = operation index, data[0] = tear variant: the cut is delivered inside that flash or fuse operation |
| 6 | COUNT_START | start counting and logging persistent operations |
| 7 | COUNT_GET | reply id = operations since COUNT_START |
| 8 | OP_INFO | id = index; reply id = address, data = kind, length, number of tear variants |
| 9 | SHUTDOWN | |
| 10 | BUS_FAULT | id = number of upcoming frames to corrupt on the wire (the CAN controller retransmits) |
| 11 | DROP_RX | id = number of upcoming frames the ECU silently loses |

`tools/fgcan.py` wraps this in a `python-can` bus (`FgBus`) and a `Gateway` with the control commands, so
an unmodified `udsoncan` + `can-isotp` stack talks to the simulator exactly as it would to a SocketCAN
interface.

### Log excerpt

The first SecurityAccess exchange of a real update, copied from the `fg_ecu_sim --log` file of
`scripts/demo.sh` (the timestamps differ from run to run, the bytes do not: the simulated TRNG is seeded):

```
(0.580975) vcan0 7E8#065002003201F4AA     response to 10 02: 50 02, P2 = 0x0032 = 50 ms, P2* = 0x01F4 x 10 ms = 5000 ms
(0.582174) vcan0 7E0#022711AAAAAAAAAA     27 11 requestSeed (single frame, 2 bytes, padded with AA)
(0.582408) vcan0 7E8#1012671127D452F9     first frame, 0x012 = 18 bytes: 67 11 and the first 4 seed bytes
(0.583420) vcan0 7E0#300000AAAAAAAAAA     tester's flow control: clear to send, BS = 0, STmin = 0
(0.583654) vcan0 7E8#21644167C6903317     consecutive frame 1
(0.583884) vcan0 7E8#22E5170442F1AAAA     consecutive frame 2: the last 5 seed bytes, then 2 bytes of padding
(0.585702) vcan0 7E0#101227123ED9D43D     27 12 sendKey: first frame, 18 bytes, first 4 key bytes
(0.585938) vcan0 7E8#300000AAAAAAAAAA     the ECU's flow control: BS = 0, STmin = 0
(0.586947) vcan0 7E0#21F07FB2DAE647F3     consecutive frame 1
(0.587177) vcan0 7E0#22B549512E8EAAAA     consecutive frame 2
(0.587761) vcan0 7E8#026712AAAAAAAAAA     67 12: access granted
```

The annotations are not part of the log. Back-to-back frames of one sender are 230 to 236 µs apart
(115 to 118 bit times at 500 kbit/s) because the model charges every frame its exact bit-stuffed length;
the longer gaps are the tester's own reaction time.
