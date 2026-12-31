# MacLinkAll

> **One native menu bar icon to link all your Macs** — Thunderbolt / USB4, Ethernet, Wi-Fi, or virtual LAN, auto-selecting the fastest link.

**MacLinkAll** is an ultra-lightweight, 100% native Swift macOS menu bar utility built for multi-Mac desks. It unifies three daily pain points into a single native `.app` (~5 MB, zero Electron/JVM/WebView):

1. **Smart Link Selection (`MacLinkNetwork`)**: Discovers peers automatically (Bonjour + optional manual static peer IP), scores active interfaces in strict priority (**Thunderbolt/USB4 `bridge*` > Wired Ethernet > Wi-Fi > Virtual LAN**), supports one-click interface pinning (e.g. lock `bridge0`), and encrypts all traffic end-to-end with **X25519 Ephemeral ECDH + HKDF-SHA256 + AES-256-GCM** mutually authenticated by a shared pairing code and mandatory Keychain-backed **Ed25519 device identity keys**.
2. **Universal Control Continuity Keeper (`MacLinkContinuity`)**:
   - **BLE Keepalive**: Sends lightweight periodic CoreBluetooth advertisements (default every 8s) to prevent Universal Control's notorious 45-second `BLE NearbyInfo lost` disconnect.
   - **Universal Clipboard Decoupling**: Detects `com.apple.coreservices.useractivityd`'s `ClipboardSharingEnabled` state (including `root:wheel` plist ownership checks) and lets you disable Apple's slow/buggy Universal Clipboard while keeping Universal Control keyboard & mouse intact.
3. **Full-Type Lightning Clipboard & Direct File Drop (`MacLinkClipboard`)**:
   - **`NSPasteboardContentsCurrentHostOnly`** writes to eliminate conflicts with Apple's Continuity stack.
   - **WeChat / QQ 4.x Hybrid Image Fix**: Debounces rapid double `changeCount` writes and dual-writes `public.file-url` + `public.png` + `public.tiff` so screenshots paste cleanly into WeChat, QQ, browsers, Notes, and Finder.
   - **Large Image Transcoding**: Hardware-accelerated `ImageIO` TIFF-to-PNG compression for oversized screenshots.
   - **Nested Folders & Files**: Resolves Finder `file:///.file/id=...` references, safely packs nested trees (including Unicode names and empty directories, rejecting symlinks / traversal), and verifies SHA-256 integrity.
   - **4-Layer Loop Prevention**: `changeCount` gating, local write-back window guard, content/pixel SHA-256 TTL deduplication, and `PeerID + HLC` origin filtering.
   - **Two-Tier Password Policy**: Syncs password-manager copies (`ConcealedType` / `TransientType`) over your local encrypted link by default, while keeping them **invisible in history and never written to disk**.
   - **Menu Bar Drag & Drop**: Drag files or folders directly onto the MacLinkAll menu bar icon to send them straight to your peer's `~/Downloads/MacLinkAll/`.
   - **Plain-Text Sanitize Hotkey (`⌘⌥⇧V`)**: Strips rich-text formatting in place with one global shortcut.

## Roadmap

- **Phase 1 (v0.1)**: Pure native Swift Universal macOS menu bar app (`macOS 14+`, Apple Silicon + Intel) unifying smart-link networking, Universal Control BLE keepalive + decoupling, full-type clipboard, and menu bar drag-and-drop transfer.
- **Phase 2 (v0.2 — Current)**: Independent dual-screen keyboard/mouse + native USB Magic Trackpad 2 (`05AC:0265`) multi-touch bridge over ESP32-S3 (`firmware/maclink_hid_bridge/` + `MacLinkBridge`) over the encrypted `0x80` (`controlReserved`) channel, with 500ms hardware dead-man watchdog and `⌃⌥⌘Esc` emergency release (no screen mirroring).

## Build & Run (No Full Xcode Required)

Works directly with macOS **Command Line Tools** (`swift` 6.0+):

```bash
# 1. Run zero-dependency local self-test suite (works even without Xcode XCTest)
swift run MacLinkSelftest

# 2. Build & assemble MacLinkAll.app (native architecture or Universal arm64+x86_64)
./scripts/bundle.sh
./scripts/bundle.sh --universal-build

# 3. Optional: build & buttonlessly flash ESP32-S3 HID Bridge firmware (macOS + ESP-IDF v6.1+)
./scripts/flash_bridge.sh

# 4. Optional: create a local trusted code-signing certificate so macOS 27.2+ remembers
#    "Allow Paste from Other Apps: Always Allow" across rebuilds
./scripts/setup_local_codesign.sh
CODESIGN_IDENTITY="MacLinkAll Local Dev" ./scripts/bundle.sh --universal-build

# 5. Run full XCTest / Swift Testing suite (when Xcode is installed or in CI)
swift test
```

## Protocol Specification

The wire protocol (`MacLinkProtocol v3`) is documented in [docs/PROTOCOL.md](./docs/PROTOCOL.md) and is intentionally language-agnostic, enabling future lightweight companion clients on Windows or Linux without adding cross-language FFI overhead to macOS. Protocol v3 requires `MacLinkAll v0.1.6+` on both Macs (v1/v2 development builds are rejected cleanly during handshake).

## License & Trademark

- Code is licensed under **GNU GPL v3.0** ([LICENSE](./LICENSE)).
- The **MacLinkAll** name, logo, and official hardware marks are reserved — see [TRADEMARK.md](./TRADEMARK.md).
