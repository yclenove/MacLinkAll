#!/usr/bin/env bash
set -euo pipefail

# MacLinkAll ESP32-S3 HID Bridge buttonless builder & flasher (macOS + ESP-IDF v6.1.x)
# Preserves Feature 0xE1 mode=0x01 remote download entry across every firmware update.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
FW_DIR="$ROOT_DIR/firmware/maclink_hid_bridge"
BUILD_STAGE="$(mktemp -d /tmp/maclink_hid_bridge_stage.XXXXXX)"
trap 'rm -rf "$BUILD_STAGE"' EXIT
cp -R "$FW_DIR/." "$BUILD_STAGE/"
rm -rf "$BUILD_STAGE/build"
BUILD_DIR="$BUILD_STAGE/build"

export PATH="$HOME/esp/pybin:/opt/homebrew/bin:/usr/local/bin:$PATH"
export IDF_PATH="${IDF_PATH:-$HOME/esp/esp-idf-v6.1.1}"
export IDF_TOOLS_PATH="${IDF_TOOLS_PATH:-$HOME/esp/.espressif}"

if [[ ! -f "$IDF_PATH/export.sh" ]]; then
  echo "ERROR: ESP-IDF not found at $IDF_PATH" >&2
  exit 1
fi

set +u
# shellcheck disable=SC1091
source "$IDF_PATH/export.sh" >/dev/null
set -u

PY_IDF="$(command -v python3 || command -v python || true)"
if [[ -z "$PY_IDF" ]]; then
  echo "ERROR: Python interpreter not found after sourcing $IDF_PATH/export.sh" >&2
  exit 1
fi

if [[ -z "${PY_HID:-}" ]]; then
  if command -v python3 >/dev/null 2>&1 && python3 -c "import hid" >/dev/null 2>&1; then
    PY_HID="$(command -v python3)"
  elif [[ -x "$HOME/esp/diy-magic-trackpad/tools/.venv-hid/bin/python" ]] && "$HOME/esp/diy-magic-trackpad/tools/.venv-hid/bin/python" -c "import hid" >/dev/null 2>&1; then
    PY_HID="$HOME/esp/diy-magic-trackpad/tools/.venv-hid/bin/python"
  else
    PY_HID=""
  fi
fi

if [[ -n "${PY_HID:-}" ]]; then
  PY_HID="$(command -v "$PY_HID" || true)"
fi
HAS_PY_HID=0
if [[ -n "${PY_HID:-}" && -x "$PY_HID" ]] && "$PY_HID" -c "import hid" >/dev/null 2>&1; then
  HAS_PY_HID=1
fi

cd "$BUILD_STAGE"
idf.py set-target esp32s3
idf.py build

list_espressif_ports() {
  "$PY_IDF" - <<'PY'
import serial.tools.list_ports
ports = []
for p in serial.tools.list_ports.comports():
    if p.vid == 0x303A and p.pid in (0x0002, 0x0009, 0x1001):
        dev = p.device.replace("/dev/tty.", "/dev/cu.", 1) if p.device.startswith("/dev/tty.") else p.device
        ports.append(dev)
for dev in sorted(set(ports)):
    print(dev)
PY
}

find_maclink_hid_candidates() {
  [[ "$HAS_PY_HID" -eq 1 ]] || return 1
  "$PY_HID" - <<'PY'
import sys, hid

all_maclink = [
    d for d in hid.enumerate()
    if d["vendor_id"] == 0x05AC and d["product_id"] == 0x0265
    and (d.get("serial_number") or "").startswith(("MACLINK", "ESP32S3"))
]
strict = [d for d in all_maclink if d.get("usage_page") == 0xFF00 and d.get("usage") == 0x0D]
chosen = strict if strict else [d for d in all_maclink if d.get("interface_number") == 1]

seen_paths = set()
unique = []
for d in chosen:
    p = d.get("path")
    if p not in seen_paths:
        seen_paths.add(p)
        unique.append(d)

if len(unique) > 1:
    print(f"ERROR: Multiple ({len(unique)}) MacLink ESP32-S3 HID bridges detected; unplug extra boards or set FLASH_PORT.", file=sys.stderr)
    sys.exit(2)
sys.exit(0 if len(unique) == 1 else 1)
PY
}

PORT=""
if [[ -n "${FLASH_PORT:-}" ]]; then
  if [[ ! -e "$FLASH_PORT" ]]; then
    echo "ERROR: Specified FLASH_PORT=$FLASH_PORT does not exist" >&2
    exit 2
  fi
  PORT="$FLASH_PORT"
else
  set +e
  find_maclink_hid_candidates
  HID_RC=$?
  set -e
  if [[ "$HID_RC" -eq 2 ]]; then
    exit 2
  elif [[ "$HID_RC" -eq 0 ]]; then
    PRE_PORTS="$(list_espressif_ports || true)"
    echo "[flash_bridge] Requesting ROM download mode via Feature 0xE1 mode=0x01..."
    "$PY_HID" - <<'PY'
import sys, hid
VID, PID = 0x05AC, 0x0265
all_maclink = [
    d for d in hid.enumerate()
    if d["vendor_id"] == VID and d["product_id"] == PID
    and (d.get("serial_number") or "").startswith(("MACLINK", "ESP32S3"))
]
strict = [d for d in all_maclink if d.get("usage_page") == 0xFF00 and d.get("usage") == 0x0D]
cands = strict if strict else [d for d in all_maclink if d.get("interface_number") == 1]
seen_paths = set()
unique = []
for d in cands:
    p = d.get("path")
    if p not in seen_paths:
        seen_paths.add(p)
        unique.append(d)
if len(unique) != 1:
    print(f"ERROR: Expected exactly 1 MacLink ESP32-S3 bridge Interface 1, found {len(unique)}", file=sys.stderr)
    sys.exit(2)
dev = hid.device()
try:
    dev.open_path(unique[0]["path"])
    dev.send_feature_report([0xE1, 0x01, 0, 0, 0, 0, 0, 0, 0])
finally:
    dev.close()
PY
    for _ in $(seq 1 60); do
      CUR_PORTS="$(list_espressif_ports || true)"
      NEW_PORTS="$(comm -13 <(printf '%s\n' "$PRE_PORTS" | sed '/^$/d' | sort -u) <(printf '%s\n' "$CUR_PORTS" | sed '/^$/d' | sort -u) || true)"
      NEW_COUNT="$(printf '%s\n' "$NEW_PORTS" | sed '/^$/d' | wc -l | tr -d ' ')"
      if [[ "$NEW_COUNT" -eq 1 ]]; then
        PORT="$NEW_PORTS"
        break
      elif [[ "$NEW_COUNT" -gt 1 ]]; then
        echo "ERROR: Multiple new Espressif 303A download ports appeared; set FLASH_PORT manually:" >&2
        echo "$NEW_PORTS" >&2
        exit 2
      fi
      sleep 0.25
    done
    if [[ -z "$PORT" ]]; then
      echo "ERROR: Timed out waiting for newly enumerated Espressif 303A download port after 0xE1" >&2
      exit 2
    fi
  else
    if [[ "$HAS_PY_HID" -ne 1 ]] && grep -q 'MACLINK_S3' <<< "$(ioreg -p IOUSB -l -w 0 2>/dev/null || true)"; then
      echo "ERROR: MACLINK_S3 USB device detected but Python 'hid' module (hidapi) not found. Install hidapi (pip install hidapi) or set PY_HID/FLASH_PORT." >&2
      exit 2
    fi
    PRE_PORTS="$(list_espressif_ports || true)"
    PORT_COUNT="$(printf '%s\n' "$PRE_PORTS" | sed '/^$/d' | wc -l | tr -d ' ')"
    if [[ "$PORT_COUNT" -eq 1 ]]; then
      PORT="$PRE_PORTS"
    elif [[ "$PORT_COUNT" -eq 0 ]]; then
      echo "ERROR: Neither MacLink 05AC:0265 bridge nor Espressif 303A USB download port found" >&2
      exit 2
    else
      echo "ERROR: Multiple Espressif 303A ports detected; unplug unrelated boards or set FLASH_PORT:" >&2
      echo "$PRE_PORTS" >&2
      exit 2
    fi
  fi
fi

sleep 1
if [[ ! -e "$PORT" ]]; then
  echo "ERROR: Download port $PORT disappeared before flashing" >&2
  exit 2
fi
echo "[flash_bridge] Flashing $BUILD_DIR/maclink_hid_bridge.bin onto $PORT..."
"$PY_IDF" -m esptool --chip esp32s3 -p "$PORT" -b 460800 \
  --before default-reset --after watchdog-reset \
  write-flash --flash-mode dio --flash-size 16MB --flash-freq 80m \
  0x0 "$BUILD_DIR/bootloader/bootloader.bin" \
  0x8000 "$BUILD_DIR/partition_table/partition-table.bin" \
  0x10000 "$BUILD_DIR/maclink_hid_bridge.bin"

echo "[flash_bridge] Waiting for MACLINK_S3_V2 re-enumeration..."
for _ in $(seq 1 80); do
  IOR_OUT="$(ioreg -p IOUSB -l -w 0 2>/dev/null || true)"
  if grep -q 'MACLINK_S3_V2' <<< "$IOR_OUT"; then
    echo "[flash_bridge] MACLINK_S3_V2 online!"
    exit 0
  fi
  sleep 0.25
done

echo "ERROR: Device did not re-enumerate as MACLINK_S3_V2 within 20s" >&2
exit 3
