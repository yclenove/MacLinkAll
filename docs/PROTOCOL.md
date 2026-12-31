# MacLinkProtocol v1 Specification

> Status: Draft v1.0 (Phase 1 + Phase 2 control slot reserved)  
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

- Maximum single frame body size: `16 MiB` (`16_777_216` bytes). Large payloads (images, archives, direct file drops) are split into `512 KiB` chunks.

## 2. Handshake & Mutual Authentication (Phase 0 — Cleartext Control Frames)

Before any application data flows, both peers perform an authenticated ephemeral key exchange:

1. Both sides hold a user-configured **Pairing Code** (`pairingCode: UTF-8 string`).
   - Derive `pairingKey = SHA256("MacLinkAll-v1-Pairing:" || pairingCode)`.
2. **Client -> Server `handshakeInit` (`0x01`)**:
   - `protocolVersion` (`UInt16 = 1`)
   - `peerID` (UTF-8 UUID string)
   - `deviceName` (UTF-8)
   - `osVersion` (UTF-8)
   - `ephemeralPublicKey` (32-byte X25519 public key)
   - `clientNonce` (16 random bytes)
   - `authTag = HMAC-SHA256(key: pairingKey, data: "C2S:" || ephemeralPublicKey || clientNonce || peerID)`
3. **Server -> Client `handshakeAccept` (`0x02`)**:
   - Verifies client `authTag`; immediately closes connection on mismatch.
   - Generates server ephemeral X25519 key pair + `serverNonce` (16 bytes).
   - Computes `sharedSecret = X25519(serverPriv, clientPub)`.
   - Derives two directional 256-bit keys via `HKDF-SHA256(ikm: sharedSecret, salt: pairingKey || clientNonce || serverNonce)`:
     - `c2sKey` (`info: "MacLinkAll-v1-C2S"`)
     - `s2cKey` (`info: "MacLinkAll-v1-S2C"`)
   - Sends `serverEphemeralPublicKey`, `serverNonce`, server metadata, and `serverAuthTag = HMAC-SHA256(key: pairingKey, data: "S2C:" || serverPub || serverNonce || clientNonce || serverPeerID)`.
4. Client verifies `serverAuthTag` and derives the identical `(c2sKey, s2cKey)` pair.

## 3. Encrypted Application Frames

All post-handshake frames use **AES-256-GCM**:

- **Nonce (12 bytes)**: `4-byte direction tag ("C2S\0" or "S2C\0") || 8-byte BigEndian monotonic counter (starting at 1)`.
- **AAD**: `8-byte counter (BigEndian)`.
- **Body**: `counter (8 bytes BE) || ciphertext || 16-byte GCM tag`.
- **Plaintext Envelope** (inside ciphertext):
  - `frameType` (`UInt8`)
  - `flags` (`UInt8`)
  - `hlcTimestampMs` (`UInt64 BE`)
  - `hlcCounter` (`UInt32 BE`)
  - `payload` (`bytes`, JSON header or binary chunk)

## 4. Frame Types

| Code | Name | Direction | Purpose |
| :--- | :--- | :--- | :--- |
| `0x10` | `ping` | Bidirectional | Link RTT probe & keepalive |
| `0x11` | `pong` | Bidirectional | Echo probe timestamp for RTT measurement |
| `0x20` | `clipOffer` | Sender -> Peer | Announces a new clipboard item (`transferID`, `kind`, `sha256`, `totalBytes`, `isConcealed`, `mimeHint`, `summary`, `filename`) |
| `0x21` | `clipChunk` | Sender -> Peer | Binary chunk (`transferID` 16B UUID + `chunkIndex` UInt32 BE + raw data) |
| `0x22` | `clipCommit` | Sender -> Peer | Finalizes transfer and triggers SHA-256 verification & pasteboard commit |
| `0x30` | `fileDropOffer` | Sender -> Peer | Direct drag-and-drop transfer to peer's `~/Downloads/MacLinkAll/` |
| `0x31` | `fileDropAck` | Peer -> Sender | Confirms saved path or error |
| `0x40` | `peerStatus` | Bidirectional | Announces active interface type, BLE keepalive state, Universal Clipboard decoupling state |
| `0x80` | `controlReserved` | Bidirectional | **Reserved for Phase 2** (ESP32-S3 `05AC:0265` native multi-touch HID bridge frames) |

## 5. Directory Archive Format (`MLAR1`)

Nested files & folders use a minimal deterministic binary archive format (`MLAR1`) with zero external tool dependency:

- Header: `"MLAR1"` (5 bytes) + `entryCount` (`UInt32 BE`)
- Per entry:
  - `entryType` (`UInt8`: `0` = regular file, `1` = directory)
  - `permissions` (`UInt16 BE`, POSIX mode masked to `0o777`)
  - `pathLen` (`UInt32 BE`) + UTF-8 relative path (strictly validated: non-empty, no leading `/`, no `..` component, no null byte)
  - `dataLen` (`UInt64 BE`, `0` for directories) + raw file bytes
- Symlinks, sockets, FIFOs, and device nodes are strictly rejected or skipped to prevent path-escape attacks.
- Whole-archive SHA-256 is verified on `clipCommit` / `fileDropOffer` completion before extracting to disk.
