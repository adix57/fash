#!/usr/bin/env bash
# Generate a private mTLS PKI for fash/fashd.
#
# Usage: scripts/gen-certs.sh [OUT_DIR] [SERVER_SAN]
#   OUT_DIR     destination directory (default: ~/.config/fash)
#   SERVER_SAN  subjectAltName list for server.crt
#               (default: IP:127.0.0.1,DNS:localhost)
#
# Produces:
#   ca.crt / ca.key           private certificate authority
#   server.crt / server.key   QUIC server certificate (serverAuth, SAN)
#   client.crt / client.key   client certificate (clientAuth)
#
# All keys and the directory are created owner-only. Existing files are
# overwritten. Requires the openssl CLI (OpenSSL 1.1.1+ / 3.x / 4.x).
set -euo pipefail

OUT_DIR="${1:-${HOME}/.config/fash}"
SERVER_SAN="${2:-IP:127.0.0.1,DNS:localhost}"
DAYS="${FASH_CERT_DAYS:-3650}"

if ! command -v openssl >/dev/null 2>&1; then
  echo "error: openssl not found in PATH" >&2
  exit 1
fi

umask 077
mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

TMP_DIR="$(mktemp -d "${OUT_DIR}/.gen-certs.XXXXXX")"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

gen_key() {
  openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"
}

# Certificate authority.
gen_key "$OUT_DIR/ca.key"
openssl req -x509 -new -key "$OUT_DIR/ca.key" -sha256 -days "$DAYS" \
  -subj "/CN=fash-ca" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -out "$OUT_DIR/ca.crt"

# Server certificate with SANs.
gen_key "$OUT_DIR/server.key"
openssl req -new -key "$OUT_DIR/server.key" -subj "/CN=fash-server" \
  -out "$TMP_DIR/server.csr"
cat >"$TMP_DIR/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=${SERVER_SAN}
EOF
openssl x509 -req -in "$TMP_DIR/server.csr" \
  -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -days "$DAYS" -sha256 -extfile "$TMP_DIR/server.ext" \
  -out "$OUT_DIR/server.crt"

# Client certificate.
gen_key "$OUT_DIR/client.key"
openssl req -new -key "$OUT_DIR/client.key" -subj "/CN=fash-client" \
  -out "$TMP_DIR/client.csr"
cat >"$TMP_DIR/client.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
EOF
openssl x509 -req -in "$TMP_DIR/client.csr" \
  -CA "$OUT_DIR/ca.crt" -CAkey "$OUT_DIR/ca.key" -CAcreateserial \
  -days "$DAYS" -sha256 -extfile "$TMP_DIR/client.ext" \
  -out "$OUT_DIR/client.crt"

rm -f "$OUT_DIR/ca.srl"
chmod 600 "$OUT_DIR/ca.key" "$OUT_DIR/server.key" "$OUT_DIR/client.key"
chmod 644 "$OUT_DIR/ca.crt" "$OUT_DIR/server.crt" "$OUT_DIR/client.crt"

echo "Generated mTLS certificates in $OUT_DIR:"
echo "  CA:     $OUT_DIR/ca.crt"
echo "  Server: $OUT_DIR/server.crt (SAN: $SERVER_SAN)"
echo "  Client: $OUT_DIR/client.crt"
