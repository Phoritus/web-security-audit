#!/bin/sh
# Creates a private test authority and one certificate for each demo site.
set -eu
cd /certificates
if [ ! -f ca.pem ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=wsa demo authority" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout ca-key.pem -out ca.pem
fi
day() {
    date -u -d "$1" +%Y%m%d%H%M%SZ
}
create() { # folder, first day, last day
    mkdir -p "$1"
    openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" \
        -keyout "$1/site-key.pem" -out "$1/site.csr"
    printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nauthorityKeyIdentifier=keyid\n' >"$1/site.ext"
    openssl x509 -req -in "$1/site.csr" -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
        -not_before "$(day "$2")" -not_after "$(day "$3")" -extfile "$1/site.ext" -out "$1/site.pem"
    rm "$1/site.csr" "$1/site.ext"
    chmod 644 "$1/site-key.pem"
}
create vulnerable "-85 days" "+5 days" # TLS-02: close to expiry
create fixed "-1 day" "+89 days"
