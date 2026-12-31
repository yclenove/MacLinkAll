#!/usr/bin/env bash
set -euo pipefail

# Creates a persistent local self-signed Code Signing certificate ("MacLinkAll Local Dev")
# in the current user's login keychain so macOS 27.2+ remembers "Allow Paste from Other Apps:
# Always Allow" and Local Network Privacy across rebuilds.

CERT_NAME="${1:-MacLinkAll Local Dev}"
KEYCHAIN="$HOME/Library/Keychains/login.keychain-db"

if security find-identity -v -p codesigning "$KEYCHAIN" 2>/dev/null | grep -q "$CERT_NAME"; then
  echo "[codesign] Certificate '$CERT_NAME' already exists and is valid for codesigning."
  security find-identity -v -p codesigning "$KEYCHAIN" | grep "$CERT_NAME"
  exit 0
fi

TMP_DIR="$(mktemp -d)"
chmod 700 "$TMP_DIR"
trap 'rm -rf "$TMP_DIR"' EXIT

cat > "$TMP_DIR/cert.cfg" <<CFG
[ req ]
default_bits       = 2048
distinguished_name = req_dn
x509_extensions    = codesign_ext
prompt             = no

[ req_dn ]
CN = ${CERT_NAME}
O  = MacLinkAll Local Development

[ codesign_ext ]
basicConstraints       = CA:FALSE
keyUsage               = critical, digitalSignature
extendedKeyUsage       = critical, codeSigning
subjectKeyIdentifier   = hash
CFG

echo "[codesign] Generating 10-year self-signed code signing certificate '${CERT_NAME}'..."
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
  -config "$TMP_DIR/cert.cfg" \
  -keyout "$TMP_DIR/key.pem" \
  -out "$TMP_DIR/cert.pem" 2>/dev/null

# Ephemeral random passphrase (never hardcoded)
PASS="$(openssl rand -hex 24)"
openssl pkcs12 -export -legacy \
  -inkey "$TMP_DIR/key.pem" \
  -in "$TMP_DIR/cert.pem" \
  -out "$TMP_DIR/cert.p12" \
  -passout "pass:$PASS" 2>/dev/null || \
openssl pkcs12 -export \
  -inkey "$TMP_DIR/key.pem" \
  -in "$TMP_DIR/cert.pem" \
  -out "$TMP_DIR/cert.p12" \
  -passout "pass:$PASS" 2>/dev/null

echo "[codesign] Importing into login keychain (restricted strictly to /usr/bin/codesign)..."
security import "$TMP_DIR/cert.p12" -k "$KEYCHAIN" -P "$PASS" -T /usr/bin/codesign >/dev/null

echo "[codesign] Setting user trust policy for codeSigning (macOS will ask for login password once)..."
if ! security add-trusted-cert -r trustRoot -p codeSign -k "$KEYCHAIN" "$TMP_DIR/cert.pem"; then
  echo "[codesign] ERROR: Failed to trust certificate. Re-run from an interactive desktop Terminal session." >&2
  exit 1
fi

echo "[codesign] Verifying valid codesigning identity:"
if ! security find-identity -v -p codesigning "$KEYCHAIN" | grep -q "$CERT_NAME"; then
  echo "[codesign] ERROR: Certificate was imported but is not reported as valid for codeSigning." >&2
  exit 1
fi
security find-identity -v -p codesigning "$KEYCHAIN" | grep "$CERT_NAME"
