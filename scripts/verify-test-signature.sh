#!/usr/bin/env bash
# Verify the Authenticode file digest, signer pin and timestamp without installing a root.
set -euo pipefail
file=$1
expected=${SIGNPATH_TEST_SHA256:-924BAF30180FB2C811B5D0D37D68793A040FC399363D611C9609B8DE84A78D4E}
[[ $expected =~ ^[a-fA-F0-9]{64}$ ]] || exit 1
tmp=$(mktemp -d)
trap 'rm -f "$tmp/signature.pem" "$tmp/cert.pem" "$tmp/report" && rmdir "$tmp"' EXIT
osslsigncode extract-signature -pem -in "$file" -out "$tmp/signature.pem"
openssl pkcs7 -in "$tmp/signature.pem" -print_certs | openssl x509 -out "$tmp/cert.pem"
actual=$(openssl x509 -in "$tmp/cert.pem" -outform der | sha256sum | cut -d' ' -f1)
[[ $actual == "${expected,,}" ]] || { echo "Unexpected test certificate" >&2; exit 1; }
osslsigncode verify -CAfile "$tmp/cert.pem" -TSA-CAfile /etc/ssl/certs/ca-certificates.crt \
  -require-leaf-hash "SHA256:$expected" -in "$file" | tee "$tmp/report"
grep -q 'Timestamp Server Signature verification: ok' "$tmp/report"
echo "Verified test signature. Self-signed certificate SHA-256 $actual."
