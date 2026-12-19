#!/usr/bin/env bash
# test.sh - tests of certlook with a chain made here: ./test.sh
# Needs only openssl. Runs on Linux, macOS and Git Bash on Windows.

CT="$(cd "$(dirname "$0")" && pwd)/certlook"
O="${CERTLOOK_OPENSSL:-openssl}"
# Git Bash turns "/O=Test/CN=..." into a Windows path: not these.
export MSYS2_ARG_CONV_EXCL="/O=;/CN="
D="$(mktemp -d "${TMPDIR:-/tmp}/certlook-test.XXXXXX")"; trap 'rm -rf "$D"' EXIT
cd "$D" || exit 1
pass=0 fail=0
ok()  { echo "ok    $1"; pass=$((pass + 1)); }
bad() { echo "FAIL  $1"; [[ -n "${2:-}" ]] && printf '%s\n' "$2" | sed 's/^/      /'; fail=$((fail + 1)); }
has() { if printf '%s' "$2" | grep -q -- "$3"; then ok "$1"; else bad "$1" "$2"; fi; }

# A root, an intermediate and a server certificate.
cat > ext.cnf <<'EOF'
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
[leaf]
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = DNS:server.example.com, DNS:www.example.com
EOF
$O req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -days 3650 -subj "/O=Test/CN=Test Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
$O req -newkey rsa:2048 -nodes -keyout int.key -out int.csr -subj "/O=Test/CN=Test Issuing CA" 2>/dev/null
$O x509 -req -in int.csr -CA root.pem -CAkey root.key -CAcreateserial -out int.pem -days 1825 -extfile ext.cnf -extensions ca 2>/dev/null
# A named curve (P-256) with OpenSSL and LibreSSL alike.
$O ecparam -name prime256v1 -genkey -noout -out server.key 2>/dev/null
$O req -new -key server.key -out server.csr -subj "/CN=server.example.com" 2>/dev/null
$O x509 -req -in server.csr -CA int.pem -CAkey int.key -CAcreateserial -out server.pem -days 397 -extfile ext.cnf -extensions leaf 2>/dev/null
[[ -s server.pem ]] || { echo "could not make the test certificates"; exit 1; }
# Out of order, with the key: as people get them.
cat root.pem server.pem int.pem > mixed.pem
printf 'secret\n' > pw
# The trust store: none of the test CAs, unless a test says so.
$O req -x509 -newkey rsa:2048 -nodes -keyout other.key -out store.pem -days 30 -subj "/CN=Some Public Root" \
    -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
export CERTLOOK_CAFILE="$D/store.pem"

out="$("$CT" mixed.pem 2>&1)"
has "overview: three certificates"        "$out" "server.example.com"
has "overview: root CA found"             "$out" "root CA"
has "overview: chain in order"            "$out" "Chain: 2 > 3 > 1 (complete: it ends at a root CA in this source)"

# A bundle of CAs: no chain line; the column says who signed each.
$O req -x509 -newkey rsa:2048 -nodes -keyout other-root.key -out other-root.pem -days 30 -subj "/CN=Other Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
cat root.pem int.pem other-root.pem > bundle.pem
out="$("$CT" bundle.pem 2>&1)"
has "bundle: signed by column"            "$out" "Test Issuing CA .* 1$"
if printf '%s' "$out" | grep -q "Chain:"; then bad "bundle: no chain line" "$out"; else ok "bundle: no chain line"; fi

out="$("$CT" show mixed.pem 2 2>&1)"
has "details: names"                      "$out" "DNS:server.example.com, DNS:www.example.com"
has "details: EC key"                     "$out" "EC P-256"
has "details: both usages"                "$out" "TLS Web Server Authentication, TLS Web Client Authentication"
has "details: signed by the intermediate" "$out" "certificate 3 (Test Issuing CA)"

out="$("$CT" show mixed.pem 1 --text 2>&1)"
has "--text: openssl's text"              "$out" "Public-Key: (2048 bit)"

out="$(cat server.pem | "$CT" show - 2>&1)"
has "stdin: its CA missing"               "$out" "Test Issuing CA              missing"
has "missing: explained"                  "$out" "neither in this source nor in this computer's trust store"
cat int.pem server.pem > noroot.pem
out="$(CERTLOOK_CAFILE="$D/root.pem" "$CT" noroot.pem 2>&1)"
has "trust store: in the column"          "$out" "Test Root CA                 trust store"
has "trust store: the chain complete"     "$out" "complete: 1 is signed by Test Root CA, in this computer's trust store"
out="$(CERTLOOK_CAFILE="$D/root.pem" "$CT" show noroot.pem 1 2>&1)"
has "trust store: in the details"         "$out" "Test Root CA: in this computer's trust store, not in this source"
out="$(CERTLOOK_CAFILE="$D/pw" "$CT" noroot.pem 2>&1)"
has "no trust store: said so"             "$out" "no trust store was found on this computer"

cat server.pem server.key > withkey.pem
out="$("$CT" withkey.pem 2>&1)"
has "key: belongs to the certificate"     "$out" "belongs to certificate 1"
out="$("$CT" server.csr 2>&1)"
has "CSR"                                 "$out" "CSR: CN=server.example.com"

"$CT" save mixed.pem chain.pem 2>/dev/null
first="$($O x509 -in chain.pem -noout -subject 2>/dev/null)"
has "save .pem: the server first"         "$first" "server.example.com"
has "save .pem: three in it"              "$(grep -c 'BEGIN CERT' chain.pem)" "3"

"$CT" save mixed.pem noroot.pem --no-root 2>/dev/null
has "save --no-root: two left"            "$(grep -c 'BEGIN CERT' noroot.pem)" "2"

out="$("$CT" save mixed.pem one.cer 2>&1)"
has "save .cer: refuses three"            "$out" "DER holds one certificate"
"$CT" save mixed.pem one.cer -n 2 2>/dev/null
has "save .cer -n 2: DER"                 "$($O x509 -inform DER -in one.cer -noout -subject 2>&1)" "server.example.com"

"$CT" save mixed.pem chain.p7b 2>/dev/null
has "save .p7b: read back"                "$("$CT" chain.p7b 2>&1)" "Chain: 1 > 2 > 3"

"$CT" save mixed.pem server.pfx --key server.key --pass-file pw 2>/dev/null
has "save .pfx: written"                  "$(ls server.pfx 2>&1)" "server.pfx"
out="$("$CT" server.pfx --pass-file pw 2>&1)"
has "read .pfx: the whole chain"          "$out" "Chain: 1 > 2 > 3 (complete: it ends at a root CA in this source)"
has "read .pfx: the key belongs"          "$out" "belongs to certificate 1"

"$CT" save server.pfx legacy.p12 --legacy --pass-file pw 2>/dev/null
has "save --legacy: readable"             "$("$CT" legacy.p12 --pass-file pw 2>&1)" "server.example.com"

"$CT" save server.pfx out.key --pass-file pw 2>/dev/null
has "save .key: from the pfx"             "$($O pkey -in out.key -noout -text 2>&1 | head -n1)" "Private-Key"
$O genpkey -algorithm RSA -out other.key 2>/dev/null
out="$("$CT" save mixed.pem x.pfx --key other.key --pass-file pw 2>&1)"
has "save .pfx: a key of no certificate"  "$out" "belongs to none"

out="$("$CT" save mixed.pem chain.pem 2>&1)"
has "save: no overwrite"                  "$out" "exists"

"$CT" split mixed.pem parts >/dev/null 2>&1
has "split: named by CN"                  "$(ls parts)" "Test Issuing CA.pem"
has "split: three files"                  "$(ls parts | wc -l | tr -d ' ')" "3"
"$CT" split mixed.pem parts-u -u >/dev/null 2>&1
has "split -u: underscores"               "$(ls parts-u)" "Test_Issuing_CA.pem"

$O x509 -in int.pem -outform DER -out int.der
has "DER input"                           "$("$CT" int.der 2>&1)" "intermediate"

# An EC key with explicit curve parameters (LibreSSL's "req -newkey ec").
$O ecparam -name prime256v1 -param_enc explicit -genkey -noout -out explicit.key 2>/dev/null
$O req -new -x509 -key explicit.key -out explicit.pem -days 30 -subj "/CN=explicit" 2>/dev/null
has "EC key with explicit parameters"     "$("$CT" show explicit.pem 1 2>&1)" "EC 256 bit (explicit curve parameters)"

head -c 300 /dev/urandom > random.bin
out="$("$CT" random.bin 2>&1)"
has "unknown binary: an error, no password asked" "$out" "not a certificate, CSR, key"
cp server.pfx noext.bin
has "PKCS#12 found without its extension"  "$("$CT" noext.bin --pass-file pw 2>&1)" "belongs to certificate 1"

# --public: the CCADB list (a small stand-in, with a quoted field holding a comma).
fpr() { $O x509 -in "$1" -noout -fingerprint -sha256 | sed 's/^.*=//' | tr -d ':'; }
{ echo '"CA Owner","Certificate Name","SHA-256 Fingerprint","Revocation Status","Apple Status","Google Chrome Status","Microsoft Status","Mozilla Status"'
  echo "\"Test, Inc.\",\"Test Root CA\",\"$(fpr root.pem)\",\"Not Revoked\",\"Included\",\"Included\",\"Not Included\",\"Included\""
  echo "\"Other\",\"Other Root CA\",\"0000\",\"Not Revoked\",\"Included\",\"Included\",\"Included\",\"Included\""
} > ccadb.csv
export CERTLOOK_CCADB_FILE="$D/ccadb.csv"
out="$("$CT" mixed.pem --public 2>&1)"
has "--public: stores that include it"    "$out" "Test Root CA: trusted by Apple, Chrome, Mozilla; not by Microsoft (Not Included)"
out="$("$CT" bundle.pem --public 2>&1)"
has "--public: a root not in the list"    "$out" "Other Root CA: not in the public root stores"
out="$(CERTLOOK_CAFILE="$D/root.pem" "$CT" int.pem --public 2>&1)"
has "--public: the root from the store"   "$out" "Test Root CA (the CA of 1, from the trust store): trusted by"
out="$("$CT" mixed.pem 2>&1)"
case "$out" in *"Public root stores"*) bad "--public: only when asked" "$out" ;; *) ok "--public: only when asked" ;; esac
unset CERTLOOK_CCADB_FILE

out="$("$CT" nosuchfile 2>&1)"; rc=$?
has "missing file: an error"              "$out$rc" "no such file"

echo; echo "${pass} passed, ${fail} failed ($("$CT" -V))"
(( fail == 0 ))
