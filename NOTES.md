# certlook: decisions, ideas and lessons

What the code, the README and the changelog do not say. The rules for
changes are in [CLAUDE.md](CLAUDE.md).

## Decisions

- **Bash and openssl**, not Go or Python: nothing to install on a Linux box
  or a Mac. The PowerShell version is for Windows users without Git Bash.
- **The name:** first `cert-tool`, too close to GnuTLS's `certtool`.
  `showcert` was avoided: yaroslaff/showcert does nearly the same.
- **The output of the two versions is similar, not identical** (2026-12-28):
  the README lists the differences.
- **The macOS workflow is started by hand:** its runners can queue for
  hours. The owner runs the tests on a Mac instead.

## Ideas for later, not built

- `--starttls smtp|ldap|xmpp` and `--sni NAME` for servers.
- Reading encrypted private keys with a password; `save .key --encrypt`.
- `--json` output for scripts.

## Lessons: bash and openssl

- **bash 3.2 on macOS:** no `${x,,}`, no `mapfile`, no `;;&`, no
  associative arrays; no `\|` in sed.
- **LibreSSL** (the Mac's `/usr/bin/openssl`; certlook prefers Homebrew's
  `openssl@3` when it is there):
  - the Mac's own is 3.3.6. Test with that version: it showed 6 failures
    that 3.9.2 did not;
  - DER input must be named (`-inform DER`);
  - it has no `verify -partial_chain`, but still checks the signature:
    "error 20 at 1 depth" means that the CA was found and signed, "at 0
    depth" that it was not found, "error 7" that the key is another one;
  - 3.3.6, given a CA whose own issuer is not there, says "error 2 at 1
    depth" without checking the signature: `signed_by` checks it;
  - its `s_server` cannot have `/dev/null` as input on macOS (poll() does
    not support devices): the test uses `-www`, which reads no input;
  - it refuses an IP address as the server name (`s_client -servername`);
  - `req -newkey ec` writes explicit curve parameters, shown as "EC 256 bit
    (explicit curve parameters)".
- **OpenSSL 3** asks for a PKCS#12 password when another probe reads such a
  file: probe for PKCS#12 first, and probes never ask for a pass phrase.
- **Git Bash** turns `/CN=...` into a Windows path: the tests set
  `MSYS2_ARG_CONV_EXCL`. Its openssl ends lines with `\r\n`: `$(...)` drops
  the `\r`, but files and `read` keep it, so strip it. It can bring a newer
  openssl than Linux (4.1).
- **The trust store lookup** runs `openssl verify -no-CApath -no-CAstore
  -CAfile STORE`: error 20 means "not found"; other errors (expired) still
  mean the CA is there.
- **`die` inside `$(...)`** ends only the subshell: `ask_pass` sets a
  variable instead (it once let a `.pfx` be written with an empty password).
  Caches set inside `$(...)` are lost too.
- **Names:** `-nameopt RFC2253,-esc_msb` keeps UTF-8; the first CN counts
  (an Active Directory user also has `CN=Users`).
- **Microsoft CAs** often name an `ldap:` URL before the `http:` one.
- **Speed:** each openssl run counts (Git Bash is slow at starting
  programs), so the fields of a certificate are read once and kept.
- **Tests** that grep across lines flatten the output first.

## Lessons: PowerShell and .NET

- `using namespace` lines must come first in the script.
- Extension methods are called statically:
  `[RSACertificateExtensions]::GetRSAPrivateKey($c)`, `CopyWithPrivateKey`.
- `[void]` on calls that return values (such as `Attributes.Add`), and
  `Write-Output -NoEnumerate` for byte arrays, or the output gets mixed up.
- An empty array from an `if` becomes `$null`: wrap it in `@(...)`.
- .NET's current folder is not PowerShell's: use full paths for .NET.
- `pwsh` waits for the end of standard input before it exits: run it with
  `</dev/null` in scripts and CI.
- `Read-Host` without a terminal ends `pwsh -File` silently with status 0.
- A server's chain comes from the `SslStream` validation callback
  (`ChainPolicy.ExtraStore`).
- `HttpListener` on Windows needs `http://localhost:PORT/` (not 127.0.0.1)
  without admin rights.
- **The Windows certificate store:**
  - `X509Chain` also uses the CAs Windows has kept from earlier
    (`CurrentUser\CA`, `LocalMachine\CA`), even with `CustomRootTrust`, and
    can match by name alone: certlook.ps1 checks signatures itself;
  - such a kept intermediate CA does not count as "trust store": only a
    root CA without the status `UntrustedRoot` does;
  - a TLS server made with `SslStreamCertificateContext` puts its
    intermediate CA in that store: test.ps1 must remove it. A fresh CI
    computer hides this; a second run on a real one shows it.

## Lessons: CCADB, tests and releases

- **The CCADB list** is the V5 report; the older v2 address gave 404. Only
  the columns `Apple Status`, `Google Chrome Status`, `Microsoft Status`
  and `Mozilla Status` count; "Google " is dropped from the name and
  `Revocation Status` is ignored. `CERTLOOK_CCADB_URL` and
  `CERTLOOK_CCADB_FILE` override it.
- **Other versions to test with on Linux:** bash 3.2 from
  `mirror.gcr.io/library/bash:3.2`; LibreSSL 3.9.2 from the releases of
  libressl/portable; 3.3.6 built from the tag archives of libressl/portable
  (`v3.3.6`) and libressl/openbsd (`libressl-v3.3.6`), without the git part
  of `update.sh`; OpenSSL 4 from conda-forge.
- **Before a release** the owner runs the tests on the Mac with both openssl
  versions: `/bin/bash ./test.sh` and
  `CERTLOOK_OPENSSL=/usr/bin/openssl /bin/bash ./test.sh`.
- **For a release,** give the owner a `releases/new` link with the tag and
  the title filled in, and the notes: the changelog section with each
  paragraph on one line, as GitHub shows line breaks there. Then check the
  workflow and the four attached files.
- **After a release** `CHANGELOG.md` has no `[Unreleased]` section: add one
  with the next change.
- **A Claude cloud session** can push to `main`, but not push tags, create
  releases or change repository settings: the owner does those.
