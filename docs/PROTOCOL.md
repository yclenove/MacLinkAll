# MacLinkProtocol v3 Specification

> Status: v3.0 (Mandatory Ed25519 device identity + deterministic transaction-bound upgrade confirmation + Phase 1 streaming + rich text + Phase 2 control slot reserved)
> Minimum compatible protocol version: `3` (v1/v2 development peers are rejected cleanly during handshake)
> Transport: TCP over `Network.framework` (`bridge*` > wired Ethernet > Wi-Fi > virtual LAN)  
> Language-agnostic: Designed so macOS (Swift) and optional future companions (Rust/Go/C#) interoperate cleanly without FFI coupling.

## 1. Framing

Every message over a TCP stream is a length-prefixed frame:

```text
+------------------+------------------+--------------------+
| Magic (4 bytes)  | Length (4 bytes) | Body (Length bytes)|
| "MLA1" (ASCII)   | UInt32 BigEndian | Plain or Encrypted |
+------------------+------------------+--------------------+
```

- Maximum single frame body size: `16 MiB` (`16_777_216` bytes). Large payloads (images, archives, direct file drops) are streamed in `512 KiB` chunks with a sliding backpressure window (`maxInFlightChunks = 4`, `2 MiB`).

## 2. Handshake & Mutual Authentication

1. Both sides hold a user-configured **Pairing Code** (`pairingCode: UTF-8 string`, stored in macOS Keychain; exact UTF-8 byte equality governs credential updates) and a persistent Keychain-backed **Ed25519 Device Signing Key**.
   - Device identity fingerprint: `peerID = "pk-" || lowercaseHex(SHA256(identityPublicKey)).prefix(24)`.
   - Derive `pairingKey = SHA256("MacLinkAll-v3-Pairing:" || pairingCode)`.
   - If the Ed25519 signing key cannot be read from or persisted to Keychain, networking stays locked (no ephemeral identity fallback).
2. **Client -> Server `handshakeInit` (`0x01`, cleartext)**:
   - `protocolVersion` (`UInt16 = 3`, strictly checked by both peers)
   - `peerID`, `deviceName`, `osVersion`, `identityPublicKey` (32-byte Ed25519 public key, mandatory)
   - `ephemeralPublicKey` (32-byte X25519 public key) + `clientNonce` (16 random bytes)
   - `authTag = HMAC-SHA256(key: pairingKey, data: "C2S:" || ephemeralPublicKey || clientNonce || peerID)`
   - `identitySignature = Ed25519Sign(clientSigningKey, "C2S:" || ephemeralPublicKey || clientNonce || peerID)` (mandatory)
3. **Server -> Client `handshakeAccept` (`0x02`, cleartext)**:
   - Verifies `protocolVersion == 3`, client `authTag`, `peerID` fingerprint binding, and Ed25519 `identitySignature`; closes connection immediately on mismatch.
   - Generates server ephemeral X25519 key pair + `serverNonce` (16 bytes).
   - Computes `sharedSecret = X25519(serverPriv, clientPub)` and derives directional 256-bit keys via `HKDF-SHA256(ikm: sharedSecret, salt: pairingKey || clientNonce || serverNonce)`:
     - `c2sKey` (`info: "MacLinkAll-v3-C2S"`)
     - `s2cKey` (`info: "MacLinkAll-v3-S2C"`)
   - Sends `serverEphemeralPublicKey`, `serverNonce`, server metadata (including `identityPublicKey`), `serverAuthTag = HMAC-SHA256(key: pairingKey, data: "S2C:" || serverPub || serverNonce || clientNonce || serverPeerID)`, and mandatory Ed25519 `identitySignature`.
4. **Client -> Server `handshakeConfirm` (`0x03`, FIRST encrypted frame)**:
   - Client verifies `protocolVersion == 3`, `serverAuthTag`, server `peerID` fingerprint binding, and server Ed25519 `identitySignature`, derives `(c2sKey, s2cKey)`, and sends encrypted `handshakeConfirm` (`peerID`, `protocolVersion = 3`, optional `isUpgradeProbe`, optional `upgradeID`).
   - Server promotes connection to `.connected` ONLY after decrypting and authenticating `handshakeConfirm`.
   - For deterministic single-initiator make-before-break upgrades (`localPeerID < remotePeerID`), the server verifies no conflicting upgrade transaction or other-peer inbound drain is active, then holds the incoming probe under an explicit transaction lock while sending a TCP write-side half-close (`FIN`) on the idle replaced link strictly before transmitting the encrypted reverse `handshakeConfirm` carrying `isUpgradeProbe: true` and the exact `upgradeID` on the new link. If `FIN` fails or the probe fails/times out while the replaced link is already half-closed, the server retires/closes that half-closed replaced link (instead of leaving it active) and prunes orphaned pending `fileDropAck` entries. Both sides close their write side of the replaced link inside a bounded draining pool upon promotion while draining pre-`FIN` inbound messages and delayed `fileDropAck` frames; business or ping frames are NOT accepted as implicit upgrade confirmation.

## 3. Encrypted Application Frames

All post-handshake frames use **AES-256-GCM**:

- **Nonce (12 bytes)**: `4-byte direction tag ("C2S\0" or "S2C\0") || 8-byte BigEndian monotonic counter (starting at 1)`.
- **AAD**: `8-byte counter (BigEndian)`.
- **Body**: `counter (8 bytes BE) || ciphertext || 16-byte GCM tag`.
- **Plaintext Envelope**: `frameType (UInt8) || flags (UInt8) || hlcTimestampMs (UInt64 BE) || hlcCounter (UInt32 BE) || payload`.

## 4. Frame Types

| Code | Name | Direction | Purpose |
| :--- | :--- | :--- | :--- |
| `0x01` | `handshakeInit` | Client -> Server | Cleartext ephemeral X25519 + pairing HMAC |
| `0x02` | `handshakeAccept` | Server -> Client | Cleartext server X25519 + pairing HMAC |
| `0x03` | `handshakeConfirm` | Bidirectional (C->S initial; S->C reverse on upgrade probe) | Encrypted session key & upgrade transaction confirmation |
| `0x10` | `ping` | Bidirectional | High-priority RTT probe & keepalive |
| `0x11` | `pong` | Bidirectional | High-priority RTT echo |
| `0x20` | `clipOffer` | Sender -> Peer | Clipboard offer (`text` / `richText` / `image` / `files`) |
| `0x21` | `clipChunk` | Sender -> Peer | Sequential 512 KiB chunk (`transferID` 16B + `chunkIndex` UInt32 BE + bytes) |
| `0x22` | `clipCommit` | Sender -> Peer | Finalizes transfer and verifies `offer.sha256 == commit.sha256 == computedSHA256` |
| `0x23` | `windowCredit` | Peer -> Sender | Optional receiver flow-control credit |
| `0x24` | `transferCancel` | Bidirectional | Cancels an in-flight transfer and frees temp staging files |
| `0x30` | `fileDropOffer` | Sender -> Peer | Disk-backed streaming direct transfer to `~/Downloads/MacLinkAll/<ts>-<shortID>/` |
| `0x31` | `fileDropAck` | Peer -> Sender | Explicit delivery confirmation after atomic disk unpack |
| `0x40` | `peerStatus` | Bidirectional | Active TCP interface, BLE keepalive, Universal Clipboard, and optional `bridgeCapability` |
| `0x80` | `controlReserved` | Bidirectional | **Phase 2 HID Bridge** (`ControlBridgeCodec v1`: independent dual-screen keyboard/mouse & MT2 multi-touch) |

## 5. Phase 2 Dual-Screen HID Bridge (`0x80` / `ControlBridgeCodec v1`)

- Transport: Encrypted Protocol `v3` `0x80` (`controlReserved`) frames up to `256` bytes (`maxQueuedDroppableBridgeFrames = 32` for high-rate mouse/active-touch/keepalive and `maxQueuedReliableBridgeFrames = 64` for keyboard/consumer/lift frames, so `.fileDropAck`, `.transferCancel`, `.pong`, `.sessionEnter/Exit`, `.emergencyReleaseAll`, and multi-touch lift frames never starve).
- Wire payload: `version (0x01) || opcode (UInt8) || compact LE fields`:
  - `0x00` `keepalive` (droppable; sent every 200ms while inputs are held)
  - `0x01` `sessionEnter(edge, normalizedPos 0..10000)` / `0x02` `sessionExit` / `0x03` `emergencyReleaseAll` / `0x20` `edgeReturn`
  - `0x10` `mouse(buttons, dx Int16 LE, dy Int16 LE, wheelV Int8)` (droppable)
  - `0x11` `multiTouch(buttons, flags, count <= 5, fingers x10B: x, y, id, state, type, major, minor, pressure)` (active frames droppable; lift/stop/empty frames non-droppable)
  - `0x12` `keyboard(modifiers, count <= 6, USB Page 0x07 keycodes)` / `0x13` `consumerKey(usage UInt16 LE)`
- Receiver hardware (`firmware/maclink_hid_bridge/`): ESP32-S3 enumerates `05AC:0265` (`MACLINK_S3_V2`) with 3 HID interfaces (IF0 MT2 mouse/multitouch, IF1 local-USB-only Actuator + `0xE0`/`0xE1`/`0xE2` bridge stream never exposed over network `0x80`, IF2 Boot-compatible Keyboard + Consumer Control) and a 500ms hardware dead-man watchdog.

## 6. Multi-Representation Rich Text Envelope (`MLRT1`)

- Magic: `"MLRT1"` (5 bytes)
- Sequence of `(tag: UInt8, length: UInt32 BE, bytes)`:
  - `0x01`: UTF-8 plain text (`public.utf8-plain-text`)
  - `0x02`: Raw HTML bytes (`public.html`)
  - `0x03`: Raw RTF bytes (`public.rtf`)

## 7. Streaming Directory Archive Format (`MLAR1`)

- Header: `"MLAR1"` (5 bytes) + `entryCount` (`UInt32 BE`, backfilled after streaming write)
- Per entry: `entryType` (`0` = file, `1` = dir) + `permissions` (`UInt16 BE & 0o777`) + `pathLen` (`UInt32 BE`) + validated UTF-8 relative path + `dataLen` (`UInt64 BE`) + raw bytes streamed in 256 KiB slices.
- Symlinks and special nodes are filtered BEFORE top-level registration; paths strictly reject leading `/`, `\`, `..`, NUL, depth > 64, or length > 1024.
- Unpack streams into same-volume private staging, restores directory POSIX permissions bottom-up after file creation, verifies whole-archive SHA-256, and moves atomically without overwriting existing targets.
