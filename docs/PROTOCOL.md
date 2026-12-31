# MacLinkProtocol v2 Specification

> Status: v2.0 (Phase 1 streaming + rich text + mandatory encrypted `handshakeConfirm` + Phase 2 control slot reserved)  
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

1. Both sides hold a user-configured **Pairing Code** (`pairingCode: UTF-8 string`, stored in macOS Keychain).
   - Derive `pairingKey = SHA256("MacLinkAll-v1-Pairing:" || pairingCode)`.
2. **Client -> Server `handshakeInit` (`0x01`, cleartext)**:
   - `protocolVersion` (`UInt16 = 2`, strictly checked by both peers)
   - `peerID`, `deviceName`, `osVersion`
   - `ephemeralPublicKey` (32-byte X25519 public key) + `clientNonce` (16 random bytes)
   - `authTag = HMAC-SHA256(key: pairingKey, data: "C2S:" || ephemeralPublicKey || clientNonce || peerID)`
3. **Server -> Client `handshakeAccept` (`0x02`, cleartext)**:
   - Verifies `protocolVersion` and client `authTag`; closes connection immediately on mismatch.
   - Generates server ephemeral X25519 key pair + `serverNonce` (16 bytes).
   - Computes `sharedSecret = X25519(serverPriv, clientPub)` and derives directional 256-bit keys via `HKDF-SHA256(ikm: sharedSecret, salt: pairingKey || clientNonce || serverNonce)`:
     - `c2sKey` (`info: "MacLinkAll-v1-C2S"`)
     - `s2cKey` (`info: "MacLinkAll-v1-S2C"`)
   - Sends `serverEphemeralPublicKey`, `serverNonce`, server metadata, and `serverAuthTag = HMAC-SHA256(key: pairingKey, data: "S2C:" || serverPub || serverNonce || clientNonce || serverPeerID)`.
4. **Client -> Server `handshakeConfirm` (`0x03`, FIRST encrypted frame)**:
   - Client verifies `serverAuthTag`, derives `(c2sKey, s2cKey)`, and sends encrypted `handshakeConfirm`.
   - Server promotes connection to `.connected` ONLY after decrypting and authenticating `handshakeConfirm`.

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
| `0x03` | `handshakeConfirm` | Client -> Server | Encrypted session key confirmation |
| `0x10` | `ping` | Bidirectional | High-priority RTT probe & keepalive |
| `0x11` | `pong` | Bidirectional | High-priority RTT echo |
| `0x20` | `clipOffer` | Sender -> Peer | Clipboard offer (`text` / `richText` / `image` / `files`) |
| `0x21` | `clipChunk` | Sender -> Peer | Sequential 512 KiB chunk (`transferID` 16B + `chunkIndex` UInt32 BE + bytes) |
| `0x22` | `clipCommit` | Sender -> Peer | Finalizes transfer and verifies `offer.sha256 == commit.sha256 == computedSHA256` |
| `0x23` | `windowCredit` | Peer -> Sender | Optional receiver flow-control credit |
| `0x24` | `transferCancel` | Bidirectional | Cancels an in-flight transfer and frees temp staging files |
| `0x30` | `fileDropOffer` | Sender -> Peer | Disk-backed streaming direct transfer to `~/Downloads/MacLinkAll/<ts>-<shortID>/` |
| `0x31` | `fileDropAck` | Peer -> Sender | Explicit delivery confirmation after atomic disk unpack |
| `0x40` | `peerStatus` | Bidirectional | Active TCP interface, BLE keepalive state, Universal Clipboard status |
| `0x80` | `controlReserved` | Bidirectional | **Reserved for Phase 2** (ESP32-S3 `05AC:0265` native multi-touch HID bridge) |

## 5. Multi-Representation Rich Text Envelope (`MLRT1`)

- Magic: `"MLRT1"` (5 bytes)
- Sequence of `(tag: UInt8, length: UInt32 BE, bytes)`:
  - `0x01`: UTF-8 plain text (`public.utf8-plain-text`)
  - `0x02`: Raw HTML bytes (`public.html`)
  - `0x03`: Raw RTF bytes (`public.rtf`)

## 6. Streaming Directory Archive Format (`MLAR1`)

- Header: `"MLAR1"` (5 bytes) + `entryCount` (`UInt32 BE`, backfilled after streaming write)
- Per entry: `entryType` (`0` = file, `1` = dir) + `permissions` (`UInt16 BE & 0o777`) + `pathLen` (`UInt32 BE`) + validated UTF-8 relative path + `dataLen` (`UInt64 BE`) + raw bytes streamed in 256 KiB slices.
- Symlinks and special nodes are filtered BEFORE top-level registration; paths strictly reject leading `/`, `\`, `..`, NUL, depth > 64, or length > 1024.
- Unpack streams into same-volume private staging, restores directory POSIX permissions bottom-up after file creation, verifies whole-archive SHA-256, and moves atomically without overwriting existing targets.
