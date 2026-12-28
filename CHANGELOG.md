# Changelog

## [0.3.0] - 2026-12-28

**Changed:** `-h` is a short help (the usage, and a line per command);
`--help` gives all of it, as before. Every command takes both. `certlook`
with nothing after it shows the short help and exits 2.

**Changed:** the details of a certificate (`show SOURCE N`) give the time as
well as the date it is valid from and to, in UTC. The overview and `check`
still give the date only.

**Added:** `check SOURCE [--days N] [--name NAME]` for scripts and
monitoring: OK, NOTE, WARN or CRIT per certificate, chain and name, and an
exit status of 0, 1, 2 or 3 as Nagios expects. The overview of a server
says whether its host name is in its certificate, and notes certificates
not in chain order, certificates not in the chain and a root CA the server
sends. `--complete` (show, save) downloads a missing CA from the URL its
certificate names. `certlook.ps1` reads a certificate of the Windows
certificate store (`cert:\LocalMachine\My\THUMBPRINT`, with the chain
Windows builds and its key when it can be exported) or a whole store.

**Changed:** the documentation. The help, the man page and the README say
first what certlook is for, then the common tasks. The man page has an
annotated overview (OUTPUT), the terms it uses (TERMS), its options grouped
by command, and examples by task. "The certificate" is now "the server or
client certificate" where that is meant, and the root stores are always
listed as Apple, Chrome, Microsoft, Mozilla.

**Fixed:** certlook could say `trust store` when the trust store only has
another CA with the same name. Now the CA there must have signed the
certificate. And `certlook.ps1` on Windows also found CAs that are not in
the file of `CERTLOOK_CAFILE`, as Windows keeps the CAs it has seen; now
only that file counts.

**Fixed:** `--public` was missing from the help's first line and from the
man page's SYNOPSIS, which now also lists `--pass-file`.

## [0.2.0] - 2026-12-19

**Added:** `certlook.ps1`, the PowerShell version (PowerShell 7.3 or later,
no openssl): the same commands, options and output, for Windows, macOS and
Linux; its own tests in `test.ps1`. Attached to each release.

**Added:** `install.sh` for Linux and macOS: installs certlook and its man
page from a clone, or from the latest release with
`curl -fsSL .../releases/latest/download/install.sh | bash`; `--user`,
`--uninstall`, `PREFIX=`. Attached to each release.

**Added:** `--public`: for each root CA, whether the public root stores of
Mozilla, Microsoft, Apple and Chrome include it, from the CCADB list
(downloaded with curl, kept for a week in `~/.cache/certlook/`).

**Changed:** a CA that is not in the source is now looked for in this
computer's trust store (macOS: the Keychain; elsewhere the system's CA file;
`CERTLOOK_CAFILE` to choose one). The last column says `trust store` or
`missing` instead of `not here`, a note under the table says what that
means, and for a missing CA the URL the certificate gives to download it.
The chain line says whether the chain is complete.

## [0.1.1] - 2026-12-11

**Added:** `split -u` names the files with underscores for the spaces
(`Example_Root_CA.pem`).

**Fixed:** a PKCS#12 file without its .pfx or .p12 extension made openssl
ask for a pass phrase while certlook was still finding out what the file
is. certlook now checks for PKCS#12 first, and its probes never ask.

## [0.1.0] - 2026-12-11

The first release of certlook: show certificates, and save them in another format, without remembering openssl's options. One bash script.

**Show**
- `certlook FILE` or `certlook HOST:PORT`: one line per certificate, with type, expiry, days left, subject, issuer and which certificate signed it; the chain when the source is one.
- `certlook show SOURCE N`: the details of certificate N; `--text` everything openssl knows; `--pem` the certificates as PEM.
- Reads PEM (certificates, CSR and key in any order), DER, PKCS#7, PKCS#12, a TLS server, or stdin. Private keys are never shown, only which certificate they belong to.

**Save**, in the format of the file's extension: `.pem`/`.crt` (the chain in order, `--no-root`), `.cer`/`.der` (one certificate), `.p7b`, `.pfx`/`.p12` (with the key; `--legacy` for older Windows), `.key`.

**Split** a bundle into one PEM file per certificate, named after its CN.

**Runs on** Linux, macOS (bash 3.2; Homebrew OpenSSL 3 or the system's LibreSSL) and Windows in Git Bash. Tested on all of them.

**Install:** download `certlook` and `certlook.1` from the release, then
```
sudo install -m 755 certlook /usr/local/bin/
sudo install -m 644 certlook.1 /usr/local/share/man/man1/
```

MIT License.
