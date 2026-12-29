#!/bin/sh
# Create a private CA and a server certificate signed by it.
# Usage: scripts/gen_certs.sh [extra server IPs or host names...]
set -eu
cd "$(dirname "$0")/.."
mkdir -p certs
umask 077

san="DNS:localhost,IP:127.0.0.1"
for h in "$@"; do
    case "$h" in
        *[!0-9.]*) san="$san,DNS:$h" ;;
        *)         san="$san,IP:$h" ;;
    esac
done

if [ ! -f certs/ca.key ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout certs/ca.key -out certs/ca.crt -days 825 -subj "/CN=Sockets App Local CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"
fi

openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout certs/server.key -out certs/server.csr -subj "/CN=sockets-server"
printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' "$san" > certs/san.ext
openssl x509 -req -in certs/server.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial \
    -days 397 -extfile certs/san.ext -out certs/server.crt
rm certs/server.csr certs/san.ext
chmod 644 certs/ca.crt certs/server.crt
echo "Done. Server names/addresses: $san"
echo "Copy ONLY certs/ca.crt to client machines."
