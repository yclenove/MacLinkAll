#!/usr/bin/env bash
set -euo pipefail

# MacLinkAll .app bundler & code signer (works with CommandLineTools alone, zero Xcode.app required)
# Atomic staging: builds, signs, and verifies in a temp dir before replacing dist/MacLinkAll.app!
#
# Usage:
#   ./scripts/bundle.sh                                 # Build native arch & bundle MacLinkAll.app
#   ./scripts/bundle.sh --universal-build               # Build arm64 + x86_64 Universal binary in one command
#   ./scripts/bundle.sh --no-sign                       # Skip codesigning (CI)
#   ./scripts/bundle.sh --universal <arm64_bin> <x64>   # Merge prebuilt binaries via lipo
#   CODESIGN_IDENTITY="MacLinkAll Local Dev" ./scripts/bundle.sh --universal-build

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="MacLinkAll"
BUNDLE_ID="dev.maclinkall.app"
VERSION="0.2.0"
BUILD_NUM="14"
DIST_DIR="${DIST_DIR:-$ROOT_DIR/dist}"
FINAL_APP="$DIST_DIR/$APP_NAME.app"

NO_SIGN=0
UNIVERSAL_BUILD=0
ARM64_BIN=""
X64_BIN=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-sign)
      NO_SIGN=1
      shift
      ;;
    --universal-build)
      UNIVERSAL_BUILD=1
      shift
      ;;
    --universal)
      ARM64_BIN="$2"
      X64_BIN="$3"
      shift 3
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

mkdir -p "$DIST_DIR"
LOCK_DIR="$DIST_DIR/.bundle.lock"
LOCK_ACQUIRED=0
STAGE_TMP=""
BACKUP_DIR=""
SWAP_COMMITTED=0

cleanup_on_exit() {
  local rc="${1:-$?}"
  trap - EXIT INT TERM
  # F11 + S1-14 fix: Decide rollback purely from ACTUAL on-disk state (NEVER delete a non-empty uncommitted backup!)
  if [[ "$SWAP_COMMITTED" -eq 1 ]]; then
    if [[ -n "$BACKUP_DIR" ]]; then
      rm -rf "$BACKUP_DIR"
    fi
  elif [[ -n "$BACKUP_DIR" && -d "$BACKUP_DIR" ]]; then
    if [[ -d "$BACKUP_DIR/$APP_NAME.app" ]]; then
      if [[ ! -e "$FINAL_APP" ]]; then
        if mv "$BACKUP_DIR/$APP_NAME.app" "$FINAL_APP"; then
          echo "[bundle] Restored previous $FINAL_APP after interrupted/failed swap." >&2
          rmdir "$BACKUP_DIR" 2>/dev/null || true
        else
          echo "[bundle] CRITICAL: Rollback failed; previous app preserved at $BACKUP_DIR/$APP_NAME.app" >&2
        fi
      else
        echo "[bundle] CRITICAL: Both $FINAL_APP and backup exist; backup preserved at $BACKUP_DIR/$APP_NAME.app" >&2
      fi
    else
      # Only remove BACKUP_DIR if completely empty (NEVER rm -rf an ambiguous uncommitted backup!)
      rmdir "$BACKUP_DIR" 2>/dev/null || true
    fi
  fi
  if [[ -n "$STAGE_TMP" ]]; then
    rm -rf "$STAGE_TMP"
  fi
  if [[ "$LOCK_ACQUIRED" -eq 1 ]]; then
    rm -rf "$LOCK_DIR"
  fi
  exit "$rc"
}

trap 'cleanup_on_exit $?' EXIT
trap 'cleanup_on_exit 130' INT
trap 'cleanup_on_exit 143' TERM

if ! mkdir "$LOCK_DIR" 2>/dev/null; then
  echo "[bundle] ERROR: Another bundle.sh build is currently running (lock exists: $LOCK_DIR)" >&2
  exit 1
fi
LOCK_ACQUIRED=1
echo "$$" > "$LOCK_DIR/pid"

STAGE_TMP="$(mktemp -d "$DIST_DIR/.stage-XXXXXX")"

APP_BUNDLE="$STAGE_TMP/$APP_NAME.app"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

if [[ -n "$ARM64_BIN" && -n "$X64_BIN" ]]; then
  echo "[bundle] Merging universal binary via lipo..."
  lipo -create -output "$APP_BUNDLE/Contents/MacOS/$APP_NAME" "$ARM64_BIN" "$X64_BIN"
elif [[ "$UNIVERSAL_BUILD" -eq 1 ]]; then
  echo "[bundle] Building Universal (arm64 + x86_64) release binaries separately with SwiftPM + lipo..."
  (cd "$ROOT_DIR" && swift build -c release --arch arm64 --product "$APP_NAME")
  ARM64_BUILT="$(cd "$ROOT_DIR" && swift build -c release --arch arm64 --show-bin-path)/$APP_NAME"
  cp "$ARM64_BUILT" "$STAGE_TMP/${APP_NAME}.arm64"
  (cd "$ROOT_DIR" && swift build -c release --arch x86_64 --product "$APP_NAME")
  X64_BUILT="$(cd "$ROOT_DIR" && swift build -c release --arch x86_64 --show-bin-path)/$APP_NAME"
  cp "$X64_BUILT" "$STAGE_TMP/${APP_NAME}.x86_64"
  lipo -create -output "$APP_BUNDLE/Contents/MacOS/$APP_NAME" "$STAGE_TMP/${APP_NAME}.arm64" "$STAGE_TMP/${APP_NAME}.x86_64"
else
  echo "[bundle] Building release binary with SwiftPM..."
  (cd "$ROOT_DIR" && swift build -c release --product "$APP_NAME")
  BIN_PATH="$(cd "$ROOT_DIR" && swift build -c release --show-bin-path)/$APP_NAME"
  cp "$BIN_PATH" "$APP_BUNDLE/Contents/MacOS/$APP_NAME"
fi

chmod +x "$APP_BUNDLE/Contents/MacOS/$APP_NAME"

# Generate clean vector .icns icon using system Swift + iconutil (zero actool/Xcode dependency)
ICONSET_DIR="$STAGE_TMP/AppIcon.iconset"
mkdir -p "$ICONSET_DIR"

swift - "$ICONSET_DIR" <<'SWIFT'
import AppKit
import Foundation

let outDir = CommandLine.arguments[1]
let specs: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

for (name, px) in specs {
    let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: px,
        pixelsHigh: px,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    )!
    rep.size = NSSize(width: px, height: px)
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let size = CGFloat(px)
    let rect = NSRect(x: size * 0.08, y: size * 0.08, width: size * 0.84, height: size * 0.84)
    let bg = NSBezierPath(roundedRect: rect, xRadius: size * 0.22, yRadius: size * 0.22)
    let grad = NSGradient(
        starting: NSColor(calibratedRed: 0.11, green: 0.45, blue: 0.96, alpha: 1.0),
        ending: NSColor(calibratedRed: 0.08, green: 0.72, blue: 0.64, alpha: 1.0)
    )!
    grad.draw(in: bg, angle: -45)

    NSColor.white.setStroke()
    let strokeW = max(1.5, size * 0.075)
    let leftRing = NSBezierPath(ovalIn: NSRect(x: size * 0.23, y: size * 0.34, width: size * 0.32, height: size * 0.32))
    leftRing.lineWidth = strokeW
    leftRing.stroke()

    let rightRing = NSBezierPath(ovalIn: NSRect(x: size * 0.45, y: size * 0.34, width: size * 0.32, height: size * 0.32))
    rightRing.lineWidth = strokeW
    rightRing.stroke()

    NSGraphicsContext.restoreGraphicsState()
    if let png = rep.representation(using: .png, properties: [:]) {
        try png.write(to: URL(fileURLWithPath: outDir).appendingPathComponent(name))
    }
}
SWIFT

if iconutil -c icns "$ICONSET_DIR" -o "$APP_BUNDLE/Contents/Resources/AppIcon.icns" 2>/dev/null; then
  echo "[bundle] Generated AppIcon.icns"
fi

cat > "$APP_BUNDLE/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>${APP_NAME}</string>
    <key>CFBundleExecutable</key>
    <string>${APP_NAME}</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>${APP_NAME}</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${BUILD_NUM}</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSBluetoothAlwaysUsageDescription</key>
    <string>MacLinkAll sends lightweight periodic BLE pulses to prevent macOS Universal Control from disconnecting during idle periods.</string>
    <key>NSLocalNetworkUsageDescription</key>
    <string>MacLinkAll connects directly to your other Macs over Thunderbolt, Ethernet, or LAN for encrypted clipboard and file sync.</string>
    <key>NSBonjourServices</key>
    <array>
        <string>_maclinkall._tcp</string>
    </array>
</dict>
</plist>
PLIST

plutil -lint "$APP_BUNDLE/Contents/Info.plist" >/dev/null

if [[ "$NO_SIGN" -eq 0 ]]; then
  IDENTITY="${CODESIGN_IDENTITY:-}"
  if [[ -z "$IDENTITY" ]]; then
    if security find-identity -v -p codesigning 2>/dev/null | grep -q "MacLinkAll Local Dev"; then
      IDENTITY="MacLinkAll Local Dev"
    else
      IDENTITY="-"
    fi
  fi
  echo "[bundle] Signing staged bundle with identity: $IDENTITY"
  if [[ "$IDENTITY" == "-" ]]; then
    codesign --force --deep --sign - "$APP_BUNDLE"
  else
    codesign --force --deep --options runtime --timestamp=none --sign "$IDENTITY" "$APP_BUNDLE"
  fi
  codesign --verify --deep --strict "$APP_BUNDLE"
  codesign -dv "$APP_BUNDLE" 2>&1 | grep -E "Authority|Identifier|Signature" || true
fi

# F11 + S1-14 fix: unique per-run backup dir + on-disk state-driven rollback (no vulnerable SWAPPED_OLD flag window!)
BACKUP_DIR="$(mktemp -d "$DIST_DIR/.backup-XXXXXX")"
if [[ -d "$FINAL_APP" ]]; then
  mv "$FINAL_APP" "$BACKUP_DIR/$APP_NAME.app"
fi
if ! mv "$APP_BUNDLE" "$FINAL_APP"; then
  echo "[bundle] ERROR: Failed to move staged app into $FINAL_APP; triggering rollback..." >&2
  exit 1
fi
SWAP_COMMITTED=1

echo "[bundle] Done: $FINAL_APP ($(du -sh "$FINAL_APP" | awk '{print $1}'))"
file "$FINAL_APP/Contents/MacOS/$APP_NAME"
