# certlook

Look at certificates, and save them in another format, without
remembering openssl's options. What is in this file? Which certificate
signed which? Is the chain complete, and when does it expire? What does
that server present?

certlook is one bash script that runs openssl (Linux, macOS, Git Bash on
Windows), and `certlook.ps1` is the same tool for PowerShell 7 (Windows,
macOS, Linux), without openssl.

```
$ certlook sip.example.com:5061
  #  Type         Expires      Days  Subject              Issuer               Signed by
  1  end entity   2027-06-30    192  sip.example.com      Example Issuing CA   2
  2  intermediate 2030-01-15   1122  Example Issuing CA   Example Root CA      trust store

 Chain: 1 > 2 (complete: 2 is signed by Example Root CA, in this
 computer's trust store)
 Name: sip.example.com is one of the names of certificate 1
```

One line per certificate. **Type** is `end entity` (a server or client
certificate), `intermediate` or `root CA`. **Signed by** is the number of
the certificate that signed it, `itself` for a root CA (or a self-signed
certificate), `trust store` when that CA is only in this computer's trust
store, or `missing` when it is nowhere: then the chain is incomplete, and
certlook gives the URL to download the missing CA when the certificate
names one (`--complete` downloads it). For a server, certlook also says
whether the host name is in its certificate, and notes what it sends out of
place: certificates not in chain order, extra certificates, its root CA.
The details of one certificate (`show SOURCE N`) give the exact times it is
valid, in UTC.

## Common tasks

```
certlook server.pfx                        # what it holds, how it chains
certlook show server.pfx 1                 # the details of certificate 1
certlook show server.pfx 1 --text          # every field and extension
certlook sip.example.com:5061              # what a server presents
certlook sip.example.com:5061 --public     # ... and whether Apple, Chrome,
                                           # Microsoft and Mozilla include
                                           # its root CA
pbpaste | certlook -                       # a certificate copied (macOS)
certlook server.crt --complete             # download a missing CA

certlook check sip.example.com:5061        # OK, WARN or CRIT, and the exit
                                           # status, for monitoring
certlook check 192.0.2.10:5061 --name sip.example.com --days 21

certlook save server.pfx server.crt --no-root  # PKCS#12 to certificate
certlook save server.pfx server.key            # ... and the private key
certlook save server.crt server.pfx --key server.key --legacy
                                           # to PKCS#12 for older Windows
certlook save chain.pem server.cer -n 1    # one certificate as DER
certlook split ca-bundle.pem cas/ -u       # one file per CA, named by CN
```

`certlook -h` gives the usage, `certlook --help` every option, and
`man certlook` explains it all, with the terms it uses.

## Reference

**Reads:** PEM (any number of certificates, a CSR, a private key, in any
order), DER, PKCS#7 (`.p7b`), PKCS#12 (`.pfx`, `.p12`), a TLS server
(`HOST:PORT` or an `https://` URL), and `-` for standard input.

**Writes**, in the format of the extension of the file to write:

| Extension | Format |
|---|---|
| `.pem` `.crt` | PEM: the certificates in chain order, from the server or client certificate up to the root CA (`--no-root` leaves the root out) |
| `.cer` `.der` | DER: one certificate (`-n N`) |
| `.p7b` `.p7c` | PKCS#7 |
| `.pfx` `.p12` | PKCS#12: the certificate the key belongs to, its chain and the key, readable only by you; `--legacy` for older Windows and appliances (3DES, SHA-1) |
| `.key` | the private key alone, unencrypted, readable only by you |

**check** prints OK, NOTE, WARN or CRIT per finding and exits 0 (OK), 1
(warning), 2 (critical) or 3 (cannot read the source), as monitoring tools
such as Nagios expect. CRIT: a certificate expired or not valid yet, an
incomplete chain, a name that is not in the server or client certificate
(`--name`, or the host of `HOST:PORT`; a wildcard covers one label). WARN:
a certificate that expires within `--days` (30), a self-signed server or
client certificate, certificates not in chain order, a certificate that is
not in the chain, a name only in the CN.

**--complete** (show, save) downloads a CA that is neither in the source
nor in the trust store from the http URL its certificate names ("CA
Issuers"), up to 5 CAs; `save --complete` writes them with the rest. The
bash version needs curl for it.

**Trust store:** a CA that is not in the source is looked for in this
computer's trust store: the Keychain on macOS, the Windows certificate
store for `certlook.ps1` on Windows, the system's CA file elsewhere.
`CERTLOOK_CAFILE=FILE` chooses another.

**Public root stores:** `--public` adds, for each root CA, whether Apple,
Chrome, Microsoft and Mozilla include it in their root stores. certlook
reads the list of the Common CA Database (CCADB). It downloads the list
(the bash version needs curl for it) and keeps it for a week, in
`~/.cache/certlook/`, or in `%LOCALAPPDATA%\certlook\` with `certlook.ps1`
on Windows. Only the list is downloaded; nothing of your source is sent
anywhere.

**Private keys** are never shown, only their type and which certificate
(or CSR) they belong to. **Passwords** of PKCS#12 files are asked for, or
read from a file with `--pass-file FILE`; never on the command line.

## Install

From the latest release, on Linux or macOS:

```
curl -fsSL https://github.com/krennrobert/certlook/releases/latest/download/install.sh | bash
```

It installs `certlook` and its man page into `/usr/local` (with sudo where
needed); the same again updates it. From a clone, `./install.sh` installs
that copy. Options: `--user` installs into `~/.local` without sudo,
`--uninstall` removes it, `PREFIX=DIR` chooses another place (with the
download: `... | bash -s -- --user`).

`man ./certlook.1` reads the man page without installing.

- **Linux:** bash and openssl are there.
- **macOS:** works with the system's bash 3.2. The system's openssl is
  LibreSSL; with `brew install openssl@3` certlook uses that one.
- **Windows:** in Git Bash (Git for Windows brings bash and openssl), or
  the PowerShell version below.

`CERTLOOK_OPENSSL=/path/to/openssl` chooses the openssl.

## PowerShell version

`certlook.ps1` does the same with PowerShell 7.3 or later and .NET, without
openssl. The commands and options are the same and the output is similar,
but not identical (see below). It runs on Windows, macOS and Linux. On
Windows, "this computer's trust store" is the Windows certificate store,
and a certificate of that store is a source too: `certlook.ps1
cert:\LocalMachine\My\THUMBPRINT` shows it with the chain Windows builds
(and saves it with its private key, when the key can be exported);
`certlook.ps1 cert:\LocalMachine\Root` lists a whole store.

```powershell
$d = "$env:LOCALAPPDATA\certlook"; New-Item -ItemType Directory -Force $d | Out-Null
Invoke-WebRequest https://github.com/krennrobert/certlook/releases/latest/download/certlook.ps1 -OutFile "$d\certlook.ps1"
Unblock-File "$d\certlook.ps1"
[Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ";$d", 'User')
```

Then, in a new window: `certlook.ps1 server.pfx`. Windows PowerShell 5.1
(the blue one) is too old: install PowerShell 7 with
`winget install Microsoft.PowerShell` and use `pwsh`.

Differences from the bash version:

- Some details are written the way .NET writes them, not openssl:
  `sha256RSA` for `sha256WithRSAEncryption`, `CN=a, O=b` for `CN=a,O=b`,
  other names or another order for the key usage, and a serial can start
  with `00`. Compare certificates by their SHA-256 fingerprint: it is the
  same in both.
- `--text` shows what .NET knows (`ToString` and each extension), not
  openssl's text.
- `.key` files are always PKCS#8 (`BEGIN PRIVATE KEY`); the bash version
  saves the key as it was in the source.
- Ed25519 private keys are left out: .NET cannot read them.
- Standard input (`-`) takes PEM text only; give DER and PKCS#12 as files.
- The certificates of a PKCS#7 or PKCS#12 file are numbered in chain order
  (the certificate first): such files hold an unordered set, which Windows
  hands back in its own order.
- `.key` and `.pfx` files written on Windows are not limited to you: keep
  them in your profile.

## Test

```
./test.sh
pwsh ./test.ps1
```

`test.sh` makes a test chain with openssl and checks every command;
`test.ps1` does the same for `certlook.ps1` with .NET alone. Both also read
`test-names.pem`, certificates with unusual names. GitHub runs them on
Linux and Windows for every push; the `test-macos` workflow (OpenSSL 3 and
LibreSSL) is started by hand under Actions, as macOS runners can queue for
a long time.

## Release

Set `VERSION` in `certlook`, `$VERSION` in `certlook.ps1` and the version
in `certlook.1`, move the `[Unreleased]` section of `CHANGELOG.md` to the
new version, then tag and publish a release on GitHub:

```
git tag -a vX.Y.Z -m "certlook X.Y.Z" && git push origin vX.Y.Z
```

Publishing it starts the `release` workflow: it checks that the tag matches
both versions and the man page, runs both test suites and attaches
`certlook`, `certlook.1`, `certlook.ps1` and `install.sh` to the release.

## License

MIT, see [LICENSE](LICENSE).
