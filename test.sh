#!/usr/bin/env bash
# test.sh - tests of certlook with a chain made here: ./test.sh
# Needs only openssl. Runs on Linux, macOS and Git Bash on Windows.

CT="$(cd "$(dirname "$0")" && pwd)/certlook"
NAMES="$(dirname "$CT")/test-names.pem"
O="${CERTLOOK_OPENSSL:-openssl}"
# Git Bash turns "/O=Test/CN=..." into a Windows path: not these.
export MSYS2_ARG_CONV_EXCL="/O=;/CN="
D="$(mktemp -d "${TMPDIR:-/tmp}/certlook-test.XXXXXX")"; trap 'rm -rf "$D"' EXIT
cd "$D" || exit 1
pass=0 fail=0
ok()  { echo "ok    $1"; pass=$((pass + 1)); }
bad() { echo "FAIL  $1"; [[ -n "${2:-}" ]] && printf '%s\n' "$2" | sed 's/^/      /'; fail=$((fail + 1)); }
flat() { printf '%s' "$1" | tr '\n' ' '; }
nofile() { if [[ -e "$2" ]]; then bad "$1" "$2 is there"; else ok "$1"; fi; }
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

# A server that takes the connection and says nothing (15 seconds, so it
# runs beside the other tests), without the timeout command, as on macOS.
silent=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) ;; *)
    if command -v python3 >/dev/null 2>&1; then
        mkdir tools; silent=$((20000 + RANDOM % 20000))
        # Every command there is, but timeout.
        (IFS=:; for t in $PATH; do ln -s "$t"/* tools/ 2>/dev/null; done); rm -f tools/timeout
        python3 -c "import socket, time
s = socket.socket(); s.bind(('127.0.0.1', $silent)); s.listen(5); time.sleep(40)" & quiet=$!
        ( PATH="$D/tools" CERTLOOK_OPENSSL="$(command -v "$O")" "$CT" check "127.0.0.1:${silent}" >silent.out 2>&1; echo "status $?" >>silent.out ) & waits=$!
    fi ;;
esac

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

# Names: UTF-8, a comma, the user and not "Users", two values in one part.
out="$("$CT" "$NAMES" 2>&1)"
has "names: an umlaut and a comma"        "$out" "  Größe, Server  "
has "names: an Active Directory user"     "$out" "  Jane Doe  "
has "names: two values in one part"       "$out" "  device1  "
"$CT" split "$NAMES" names >/dev/null 2>&1
has "names: in the file names of split"   "$(ls names)" "^Größe, Server.pem"

# Fixed times, as "openssl x509" cannot set them everywhere.
cat > times.pem <<'EOF'
-----BEGIN CERTIFICATE-----
MIIBLDCB06ADAgECAgkAt3oCTqWfpmEwCgYIKoZIzj0EAwIwHDEaMBgGA1UEAxMR
dGltZXMuZXhhbXBsZS5jb20wHhcNMjYwMTAyMDMwNDA1WhcNNDkwNjA3MDgwOTEw
WjAcMRowGAYDVQQDExF0aW1lcy5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABP2A7FAUE5zjgjX5qyI+uAPVtGFINayVhErTwENQPM5MjyaUR3nw
abac7WWchydkVxq3pBLEEDLz8iYepOHwHW4wCgYIKoZIzj0EAwIDSAAwRQIgDebA
r19x+X16ctCQ0WiCbqPlrVkqkcpj2wmzkWmBTpkCIQC0QzHj2PrfZ6+AYo+gZzj6
Pu3pspJDzYHA0XI0wCdkOg==
-----END CERTIFICATE-----
EOF
has "details: exact times, in UTC"        "$(TZ=America/New_York "$CT" show times.pem 1 2>&1)" \
    "Valid: *2026-01-02 03:04:05 to 2049-06-07 08:09:10 UTC ([0-9]* days left)"
has "overview: the date only"             "$("$CT" times.pem 2>&1)" " 2049-06-07  *[0-9][0-9]*  *times.example.com"
has "check: the date only"                "$("$CT" check times.pem 2>&1)" "expires on 2049-06-07 ("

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
# A CA with the right name and another key: not the one that signed it.
$O req -newkey rsa:2048 -nodes -keyout fake.key -out fake.csr -subj "/O=Test/CN=Test Issuing CA" 2>/dev/null
$O x509 -req -in fake.csr -CA root.pem -CAkey root.key -CAcreateserial -out fake.pem -days 1825 -extfile ext.cnf -extensions ca 2>/dev/null
[[ -s fake.pem ]] || bad "could not make fake.pem"
cat fake.pem root.pem > fakes.pem
out="$(CERTLOOK_CAFILE="$D/fakes.pem" "$CT" server.pem 2>&1)"
has "trust store: the name of the CA, another key" "$out" "Test Issuing CA              missing"
# The same without key identifiers: only the signature tells.
$O x509 -req -in server.csr -CA int.pem -CAkey int.key -CAcreateserial -out plain.pem -days 397 2>/dev/null
out="$(CERTLOOK_CAFILE="$D/fakes.pem" "$CT" plain.pem 2>&1)"
has "trust store: another key, no key identifiers" "$out" "Test Issuing CA              missing"
out="$(CERTLOOK_CAFILE="$D/int.pem" "$CT" plain.pem 2>&1)"
has "trust store: an intermediate CA in it" "$out" "Test Issuing CA              trust store"
cat fake.pem int.pem > twoint.pem
out="$(CERTLOOK_CAFILE="$D/twoint.pem" "$CT" plain.pem 2>&1)"
has "trust store: the right one of two CAs" "$out" "Test Issuing CA              trust store"
# The same in the source, without the CAs above them.
cat plain.pem fake.pem > wrongint.pem
has "source: the name of the CA, another key" "$("$CT" wrongint.pem 2>&1)" "Test Issuing CA              missing"
cat plain.pem fake.pem int.pem > bothint.pem
has "source: the right one of two CAs"    "$("$CT" bothint.pem 2>&1)" "Test Issuing CA              3$"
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

cat other-root.pem server.pem int.pem root.pem > cafirst.pem
"$CT" save cafirst.pem cafirst-saved.pem 2>/dev/null
has "save: the server before another CA"  "$($O x509 -in cafirst-saved.pem -noout -subject 2>/dev/null)" "server.example.com"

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

# A password that cannot be read: an error, and no file with an open key.
out="$("$CT" save server.pfx nopass.pfx --pass-file nosuchfile 2>&1)$?"
has "save .pfx: no password file"         "$out" "cannot read the password file1$"
"$CT" save mixed.pem nopass.pfx --key server.key --pass-file nosuchfile 2>/dev/null
: > empty
out="$("$CT" save mixed.pem nopass.pfx --key server.key --pass-file empty 2>&1)"
has "save .pfx: an empty password file"   "$out" "no password in its first line"
if command -v setsid >/dev/null 2>&1; then
    out="$(setsid -w "$CT" save mixed.pem nopass.pfx --key server.key </dev/null 2>&1)"
    has "save .pfx: no terminal to ask on" "$out" "a PKCS#12 password is needed: --pass-file FILE"
fi
if command -v python3 >/dev/null 2>&1 && python3 -c 'import pty' 2>/dev/null; then
    cat > typed.py <<'EOF1'
# typed.py ANSWER ANSWER COMMAND... - run COMMAND in a terminal of its own.
import os, pty, sys
pid, fd = pty.fork()
if pid == 0: os.execvp(sys.argv[3], sys.argv[3:])
out, asked = b"", [(b"Password", sys.argv[1]), (b"Again", sys.argv[2])]
while True:
    try: got = os.read(fd, 1024)
    except OSError: break
    if not got: break
    out += got
    if asked and asked[0][0] in out: os.write(fd, asked.pop(0)[1].encode() + b"\n")
os.waitpid(pid, 0); print(out.decode())
EOF1
    out="$(python3 typed.py one two "$CT" save mixed.pem nopass.pfx --key server.key 2>&1)"
    has "save .pfx: two passwords that differ" "$out" "the two passwords differ"
    python3 typed.py one one "$CT" save mixed.pem typed.pfx --key server.key >/dev/null 2>&1
    has "save .pfx: a password typed twice" "$(echo one > one; "$CT" typed.pfx --pass-file one 2>&1)" "belongs to certificate 1"
fi
nofile "save .pfx: none of them wrote a file" nopass.pfx

# What others may read: certificates, not keys.
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) ;; *)
    ( umask 022; "$CT" save mixed.pem mode.crt; "$CT" save withkey.pem mode.pfx --pass-file pw; "$CT" save withkey.pem mode.key ) 2>/dev/null
    has "permissions: .crt, .key and .pfx" "$(ls -l mode.* | cut -c1-10 | tr '\n' ' ')" "^-rw-r--r-- -rw------- -rw------- $" ;;
esac

# Arguments: none is dropped silently, and nothing is left behind.
has "show: one N too many"                "$("$CT" show mixed.pem 1 2 2>&1)" "one SOURCE and one N"
has "save: -n without a number"           "$("$CT" save mixed.pem x.pem -n 2>&1)" "save: -n needs a value"
has "save: a directory that is not there" "$("$CT" save mixed.pem nodir/x.pem 2>&1)" "nodir/x.pem: no such directory"
"$CT" split nosuchfile newdir 2>/dev/null
nofile "split: no directory without a source" newdir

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
# Two CAs with the same name in the trust store: the one that signed it.
$O req -x509 -newkey rsa:2048 -nodes -keyout twin.key -out twin.pem -days 3650 -subj "/O=Test/CN=Test Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
cat twin.pem root.pem > twins.pem
out="$(CERTLOOK_CAFILE="$D/twins.pem" "$CT" int.pem --public 2>&1)"
has "--public: the right one of two CAs"  "$out" "Test Root CA (the CA of 1, from the trust store): trusted by"
out="$("$CT" mixed.pem 2>&1)"
case "$out" in *"Public root stores"*) bad "--public: only when asked" "$out" ;; *) ok "--public: only when asked" ;; esac
unset CERTLOOK_CCADB_FILE

# check: the exit status says it (0 OK, 1 warning, 2 critical, 3 unknown).
cat server.pem int.pem root.pem > good.pem
out="$("$CT" check good.pem --name www.example.com 2>&1)"; rc=$?
has "check: all OK"                       "$(flat "$out")$rc" "== OK0$"
out="$("$CT" check good.pem --days 500 2>&1)"; rc=$?
has "check: expires within --days"        "$(flat "$out")$rc" "expires on .* in [0-9]* days.*== WARNING: 1 warning(s)1$"
out="$("$CT" check mixed.pem 2>&1)"; rc=$?
has "check: not in chain order"           "$(flat "$out")$rc" "not in chain order (2 > 3 > 1).*1$"
out="$("$CT" check good.pem --name other.example.com 2>&1)"; rc=$?
has "check: a wrong name"                 "$(flat "$out")$rc" "other.example.com is not a name of certificate 1 (server.example.com, www.example.com).*2$"
out="$("$CT" check server.pem 2>&1)"; rc=$?
has "check: an incomplete chain"          "$(flat "$out")$rc" "CRIT  Chain: 1 (incomplete.*2$"
cat server.pem int.pem other-root.pem > extra.pem
out="$(CERTLOOK_CAFILE="$D/root.pem" "$CT" check extra.pem 2>&1)"; rc=$?
has "check: a certificate of no chain"    "$(flat "$out")$rc" "certificate 3 (Other Root CA) is not in the chain of certificate 1.*1$"
out="$("$CT" check cafirst.pem --name server.example.com 2>&1)"
has "check: the server after another CA"  "$out" "server.example.com is one of the names of certificate 2"
$O x509 -req -in server.csr -signkey server.key -out self.pem -days 300 -extfile ext.cnf -extensions leaf 2>/dev/null
out="$("$CT" check self.pem 2>&1)"; rc=$?
has "check: self-signed"                  "$(flat "$out")$rc" "WARN  Chain: 1 (self-signed: no CA signed it).*1$"
has "details: self-signed, no root CA"    "$("$CT" show self.pem 1 2>&1)" "Signed by: *itself (self-signed)"
out="$("$CT" check "$NAMES" --name 2001:db8::1 2>&1)"
has "name: an IPv6 address, written short" "$out" "2001:db8::1 is one of the names of certificate 1"
has "name: another IPv6 address"          "$("$CT" check "$NAMES" --name 2001:db8::2 2>&1)" "2001:db8::2 is not a name"
out="$("$CT" check nosuchfile 2>&1)"; rc=$?
has "check: unknown"                      "$(flat "$out")$rc" "no such file.*3$"

# A wildcard, and the URL of the issuing CA (for --complete).
WWW_PORT=$((20000 + RANDOM % 20000))
cat >> ext.cnf <<EOF2
[aia]
basicConstraints = CA:FALSE
subjectAltName = DNS:*.example.net, IP:127.0.0.1
authorityInfoAccess = caIssuers;URI:http://127.0.0.1:${WWW_PORT}/int.der
[ldap]
authorityInfoAccess = caIssuers;URI:ldap://ca.example.com/CN=Test,caIssuers;URI:http://127.0.0.1:${WWW_PORT}/int.der
EOF2
$O req -new -key server.key -out aia.csr -subj "/CN=wild.example.net" 2>/dev/null
$O x509 -req -in aia.csr -CA int.pem -CAkey int.key -CAcreateserial -out aia.pem -days 397 -extfile ext.cnf -extensions aia 2>/dev/null
out="$("$CT" check aia.pem --name a.example.net 2>&1)"
has "name: a wildcard"                    "$out" "a.example.net is one of the names"
out="$("$CT" check aia.pem --name a.b.example.net 2>&1)"
has "name: a wildcard is one label"       "$out" "a.b.example.net is not a name"
out="$("$CT" check aia.pem --name 127.0.0.1 2>&1)"
has "name: an IP address"                 "$out" "127.0.0.1 is one of the names"

if command -v python3 >/dev/null 2>&1; then
    mkdir www; $O x509 -in int.pem -outform DER -out www/int.der
    (cd www && exec python3 -m http.server "$WWW_PORT" --bind 127.0.0.1 >/dev/null 2>&1) & www=$!
    for i in 1 2 3 4 5 6 7 8 9 10; do curl -fs -o /dev/null "http://127.0.0.1:${WWW_PORT}/int.der" && break; sleep 0.5; done
    out="$(CERTLOOK_CAFILE="$D/root.pem" "$CT" aia.pem --complete 2>&1)"
    has "--complete: the CA downloaded"   "$out" "Downloaded (--complete): 2 (Test Issuing CA) from http://127.0.0.1"
    has "--complete: the chain complete"  "$out" "Chain: 1 > 2 (complete"
    # A Microsoft CA gives an ldap URL first.
    $O x509 -req -in aia.csr -CA int.pem -CAkey int.key -CAcreateserial -out ldap.pem -days 397 -extfile ext.cnf -extensions ldap 2>/dev/null
    out="$(CERTLOOK_CAFILE="$D/root.pem" "$CT" ldap.pem --complete 2>&1)"
    has "--complete: an ldap URL first"   "$out" "Downloaded (--complete): 2 (Test Issuing CA) from http://127.0.0.1"
    CERTLOOK_CAFILE="$D/root.pem" "$CT" save aia.pem aia-full.pem --complete 2>/dev/null
    out="$("$CT" aia-full.pem 2>&1)"
    has "--complete: save writes it"      "$out" "Test Issuing CA .* 2$"
    out="$("$CT" aia.pem 2>&1)"
    has "--complete: only when asked"     "$out" "can be downloaded from http://127.0.0.1:${WWW_PORT}/int.der (--complete does it)"
    kill "$www" 2>/dev/null; wait "$www" 2>/dev/null
else
    ok "--complete: skipped (no python3 for a web server)"
fi

# A TLS server: its name, and what it sends.
TLS_PORT=$((20000 + RANDOM % 20000))
cat int.pem root.pem > sent.pem
# LibreSSL has no -cert_chain; it sends the chain it finds in -CAfile.
if $O s_server -help 2>&1 | grep -q -- '-cert_chain'; then chain=-cert_chain; else chain=-CAfile; fi
# -www: it does not read its input. LibreSSL's would wait for /dev/null on
# macOS, and never answer.
$O s_server -accept "$TLS_PORT" -cert server.pem -key server.key $chain sent.pem -www </dev/null >/dev/null 2>&1 & srv=$!
for i in 1 2 3 4 5 6 7 8 9 10; do
    "$CT" "127.0.0.1:${TLS_PORT}" >/dev/null 2>&1 && break; sleep 0.5
done
out="$("$CT" "127.0.0.1:${TLS_PORT}" 2>&1)"
has "server: its chain"                   "$out" "Chain: 1 > 2 > 3 (complete"
has "server: the name checked"            "$out" "Name: 127.0.0.1 is not a name of certificate 1"
has "server: the root sent"               "$out" "Note: the server sends the root CA (3)"
out="$("$CT" check "127.0.0.1:${TLS_PORT}" --name server.example.com 2>&1)"; rc=$?
has "check server: --name, root a note"   "$(flat "$out")$rc" "server.example.com is one of the names.*NOTE  the server sends the root CA.*== OK0$"
kill "$srv" 2>/dev/null; wait "$srv" 2>/dev/null

out="$("$CT" -h 2>&1)"
case "$out" in *"Usage:"*"check  OK"*) case "$out" in *"Examples:"*) bad "-h: short" "$out" ;; *) ok "-h: short" ;; esac ;; *) bad "-h: short" "$out" ;; esac
has "-h: also without openssl"            "$(CERTLOOK_OPENSSL=/nosuch/openssl "$CT" -h 2>&1)" "Usage:"
has "without openssl: said so"            "$(CERTLOOK_OPENSSL=/nosuch/openssl "$CT" mixed.pem 2>&1)" "openssl not found"
has "--help: all of it"                   "$("$CT" save --help 2>&1)" "Examples:"

out="$("$CT" nosuchfile 2>&1)"; rc=$?
has "missing file: an error"              "$out$rc" "no such file"

if [[ -n "$silent" ]]; then
    wait "$waits"; kill "$quiet" 2>/dev/null; wait "$quiet" 2>/dev/null
    has "a server that says nothing"      "$(flat "$(cat silent.out)")" "no certificate (no TLS on that port, or not reachable).*status 3$"
fi

echo; echo "${pass} passed, ${fail} failed ($("$CT" -V))"
(( fail == 0 ))
