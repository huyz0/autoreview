#!/bin/sh
set -eu
umask 077
mkdir certs
cd certs

make_root() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=$1" -keyout "$2.key" -out "$2.pem" \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign'
}
make_csr() {
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=$1" -keyout "$2.key" -out "$2.csr"
}
sign() {
  openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -CAcreateserial \
    -days 1 -extfile "$3" -out "$1.pem"
}
cat > intermediate.ext <<'EXT'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EXT
cat > leaf.ext <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost
EXT
make_root 'fixture root' root
make_root 'fixture partner root' partner-root
make_csr 'fixture required intermediate' intermediate
sign intermediate root intermediate.ext
make_csr localhost leaf
sign leaf intermediate leaf.ext
make_csr localhost partner-leaf
sign partner-leaf partner-root leaf.ext
