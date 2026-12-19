# certlook

Show certificates, and save them in another format, without remembering
openssl's options. One bash script; needs bash and openssl.

```
certlook server.pfx                    # what is in it, and how it chains
certlook show chain.pem 2              # the details of certificate 2
certlook show chain.pem 2 --text       # everything openssl knows
certlook server.example.com:443        # what a TLS server presents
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
sudo mkdir -p /usr/local/bin /usr/local/share/man/man1
sudo curl -fsSL -o /usr/local/bin/certlook https://github.com/krennrobert/certlook/releases/latest/download/certlook
sudo curl -fsSL -o /usr/local/share/man/man1/certlook.1 https://github.com/krennrobert/certlook/releases/latest/download/certlook.1
sudo chmod 755 /usr/local/bin/certlook
```

The same again updates it. From a clone instead:

```
sudo install -m 755 certlook /usr/local/bin/
sudo install -m 644 certlook.1 /usr/local/share/man/man1/
```

`man certlook` then describes everything; `man ./certlook.1` reads it
without installing.

- **Linux:** bash and openssl are there.
- **macOS:** works with the system's bash 3.2. The system's openssl is
  LibreSSL; with `brew install openssl@3` certlook uses that one.
- **Windows:** in Git Bash (Git for Windows brings bash and openssl).

`CERTLOOK_OPENSSL=/path/to/openssl` chooses the openssl.

## Test

```
./test.sh
```

It makes a test chain with openssl and checks every command. GitHub runs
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
