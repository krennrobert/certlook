# certlook

Show certificates, and save them in another format, without remembering
openssl's options. One bash script; needs bash and openssl.

```
certlook server.pfx                    # what is in it, and how it chains
certlook show chain.pem 2              # the details of certificate 2
certlook show chain.pem 2 --text       # everything openssl knows
certlook server.example.com:443        # what a TLS server presents
certlook server.example.com:443 --public  # ... and whether Apple, Chrome,
                                       # Microsoft and Mozilla trust its root
certlook save server.pfx server.crt    # PKCS#12 to PEM (the chain)
certlook save server.pfx server.key    # ... and its private key
certlook save server.crt server.pfx --key server.key
certlook save chain.pem leaf.cer -n 1  # one certificate as DER
certlook split ca-bundle.pem cas/      # one file per certificate, named by CN
certlook split ca-bundle.pem cas/ -u   # ... with _ for the spaces  
```

`certlook -h` lists everything; `man certlook` explains it.

**Reads:** PEM (any number of certificates, a CSR, a private key, in any
order), DER, PKCS#7 (.p7b), PKCS#12 (.pfx/.p12), a TLS server (HOST:PORT or
an https:// URL), and `-` for stdin.

**Writes**, by the extension of the file:

| Extension | Format |
|---|---|
| `.pem` `.crt` | PEM: the certificates in chain order, from the certificate to its root (`--no-root` leaves the root out) |
| `.cer` `.der` | DER: one certificate (`-n N`) |
| `.p7b` `.p7c` | PKCS#7 |
| `.pfx` `.p12` | PKCS#12: the certificate the key belongs to, its chain and the key; `--legacy` for older Windows and appliances (3DES, SHA-1) |
| `.key` | the private key alone, unencrypted, readable only by you |

**A CA that is not in the file** is looked for in this computer's trust
store (the Keychain on macOS, the system's CA file elsewhere;
`CERTLOOK_CAFILE` chooses another). The last column then says `trust store`,
or `missing` when the chain is incomplete, with the URL to download the
missing CA when the certificate gives one.

**Is a root trusted on most computers?** `certlook FILE --public` adds, for
each root CA, whether the public root stores of Mozilla, Microsoft, Apple and
Chrome include it. It reads the list of the Common CA Database (CCADB),
downloaded with curl and kept for a week in `~/.cache/certlook/`; nothing of
your file is sent anywhere.

**Private keys** are never shown, only their type and which certificate (or
CSR) they belong to. **Passwords** of PKCS#12 files are asked for, or read
from a file with `--pass-file FILE`; never on the command line.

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

`man certlook` then describes everything; `man ./certlook.1` reads it
without installing.

- **Linux:** bash and openssl are there.
- **macOS:** works with the system's bash 3.2. The system's openssl is
  LibreSSL; with `brew install openssl@3` certlook uses that one.
- **Windows:** in Git Bash (Git for Windows brings bash and openssl), or
  the PowerShell version below.

`CERTLOOK_OPENSSL=/path/to/openssl` chooses the openssl.

## PowerShell version

`certlook.ps1` does the same with PowerShell 7.3 or later and .NET, without
openssl: the same commands, options and output. It runs on Windows, macOS
and Linux. On Windows, "this computer's trust store" is the Windows
certificate store.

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

- `--text` shows what .NET knows (`ToString` and each extension), not
  openssl's text.
- Standard input (`-`) takes PEM text only; give DER and PKCS#12 as files.
- The certificates of a PKCS#7 or PKCS#12 file are numbered in chain order
  (the certificate first): such files hold an unordered set, which Windows
  hands back in its own order.
- `.key` files written on Windows are not limited to you: keep them in your
  profile, or save a `.pfx` instead.

## Test

```
./test.sh
pwsh ./test.ps1
```

`test.sh` makes a test chain with openssl and checks every command;
`test.ps1` does the same for `certlook.ps1` with .NET alone. GitHub runs
it on Linux and Windows for every push; the `test-macos` workflow (OpenSSL 3
and LibreSSL) is started by hand under Actions, as macOS runners can queue
for a long time.

## Release

Set `VERSION` in `certlook` and the version in `certlook.1`, add a section
to `CHANGELOG.md`, then tag and publish a release on GitHub:

```
git tag -a v0.1.0 -m "certlook 0.1.0" && git push origin v0.1.0
```

Publishing it starts the `release` workflow: it checks that the tag
matches `VERSION`, runs the tests and attaches `certlook` and `certlook.1`
to the release.

## License

MIT, see [LICENSE](LICENSE).
