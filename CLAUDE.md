# certlook: conventions for changes

certlook is a small tool to look at certificates and save them in another
format, without remembering openssl's options. It is public on GitHub:
https://github.com/krennrobert/certlook (MIT). Two
versions with the same commands and options, and similar output:

- `certlook`: one bash script that runs openssl (Linux, macOS, Git Bash on
  Windows).
- `certlook.ps1`: PowerShell 7.3 or later with .NET, no openssl (Windows,
  macOS, Linux).

Before a change, read the README, the man page and the [Unreleased]
section of CHANGELOG.md: they say what certlook does today. `NOTES.md` has
the decisions, the ideas for later and the lessons learned.

## Rules agreed with the owner

- **Keep it small and slim.** certlook looks at certificates, converts
  them, splits bundles and checks them. It does not make CSRs or
  certificates, check revocation (OCSP, CRL) or read Java keystores.
  Propose a feature before building it, with what it costs.
- **Both versions move together.** Every feature, fix and message goes into
  `certlook` and `certlook.ps1`, with tests in `test.sh` and `test.ps1`.
  Their output is similar: the same lines and messages, but openssl and
  .NET may write a detail in their own way (the README lists these).
- **Documentation moves with the code:** `-h` (short: the usage and a line
  per command), `--help` (every option and examples), the man page
  `certlook.1`, `README.md`, and the `[Unreleased]` section of
  `CHANGELOG.md`.
- **Secrets:** private keys are never shown, only their type and which
  certificate they belong to. A PKCS#12 password is asked for, or read with
  `--pass-file FILE`; never on the command line. Nothing of the user's
  source is sent anywhere (`--public` only downloads the CCADB list;
  `--complete` only downloads CA certificates).
- **Portable:** bash 3.2 (macOS), LibreSSL (the Mac's own openssl), OpenSSL
  3, Git Bash on Windows, PowerShell 7.3 or later.
- **Generic examples:** example.com, sip.example.com, Example Root CA,
  192.0.2.10. No customer, company or real host names.
- **Releases only when the owner asks** ("prepare release X.Y.Z"): set
  `VERSION` in `certlook`, `$VERSION` in `certlook.ps1` and the version in
  `certlook.1`, move `[Unreleased]` in `CHANGELOG.md` to `[X.Y.Z] - date`.
  The owner tags and publishes the release; the release workflow attaches
  the files.
- **Ideas the owner wants to keep for later** are only written down (in
  `NOTES.md`), not built.

## Writing

Plain, short English for people who install certificates, not for
cryptographers. One word for one thing:

- "the server or client certificate" (not "the certificate" when that one
  is meant; "end entity" only in the Type column);
- "CA", "intermediate CA", "root CA", "chain", "trust store", "source";
- the root stores always in the order Apple, Chrome, Microsoft, Mozilla;
- messages start with "certlook: " on standard error.

## How we work together

- The owner writes short messages, sometimes with typos; read for the
  meaning. Answer short: what changed, what was tested, what was not, and
  the one question that is the owner's decision.
- When there are choices, give a recommendation first and say why in one
  line; the owner often answers "yes" or picks by number.
- The owner tests on real machines and pastes the output: a Debian lab
  server, a Mac (Apple silicon, bash 3.2, Homebrew OpenSSL and LibreSSL),
  and Windows with PowerShell 7. Give the exact commands to run, each in
  its own code block. When something fails there, fix the cause, add a
  test for it, and ask for the same command again.
- Commands for the owner get the code with git over SSH
  (`git@github.com:krennrobert/certlook.git`), not https or curl.
- **Instructions and lessons live in this repository:** a rule goes into
  this file, a decision, an idea or a lesson into `NOTES.md`, in the same
  commit as the change it comes from. Correct what is out of date instead
  of adding to it. The repository is public: nothing private, and no
  security problem that is not fixed yet.
- Say plainly what was not tested (for example the Mac's LibreSSL, or a
  Windows store certificate with a private key) instead of implying it
  works.
- Run both test suites before every commit: `./test.sh </dev/null` and
  `pwsh -NoProfile -File test.ps1 </dev/null`. Check that CI passed
  (Linux and Windows, bash and PowerShell) after pushing.
- Commits go to `main`, with a short message saying what and why. No pull
  requests unless asked.
