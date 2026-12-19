#!/usr/bin/env bash
# install.sh - install certlook and its man page on Linux or macOS.
#
#   ./install.sh                 from this clone, into /usr/local
#   ./install.sh --user          into ~/.local (no sudo)
#   ./install.sh --uninstall     remove it again (with --user: from ~/.local)
#   curl -fsSL https://github.com/krennrobert/certlook/releases/latest/download/install.sh | bash
#                                the latest release, downloaded
#
# PREFIX=DIR chooses another place (DIR/bin, DIR/share/man/man1).
# MIT License, see LICENSE.

set -euo pipefail

REPO="krennrobert/certlook"
PREFIX="${PREFIX:-/usr/local}"
uninstall=0

while (( $# > 0 )); do
    case "$1" in
        --user)      PREFIX="$HOME/.local" ;;
        --uninstall) uninstall=1 ;;
        -h|--help)   sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)           echo "install.sh: unknown option $1" >&2; exit 2 ;;
    esac
    shift
done

BIN="${PREFIX}/bin"
MAN="${PREFIX}/share/man/man1"

# Run as root only where this user cannot write.
SUDO=""
d="$PREFIX"; while [[ ! -e "$d" ]]; do d="$(dirname "$d")"; done
if [[ ! -w "$d" ]] || { [[ -e "$BIN" ]] && [[ ! -w "$BIN" ]]; }; then
    (( EUID == 0 )) || SUDO="sudo"
fi

if (( uninstall )); then
    $SUDO rm -f "${BIN}/certlook" "${MAN}/certlook.1"
    echo "certlook removed from ${PREFIX}"
    exit 0
fi

# The files: from this clone, or from the latest release.
here=""
[[ -f "${BASH_SOURCE[0]:-}" ]] && here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
if [[ -n "$here" && -f "${here}/certlook" && -f "${here}/certlook.1" ]]; then
    cp "${here}/certlook" "${here}/certlook.1" "$tmp/"
    from="this folder"
else
    command -v curl >/dev/null 2>&1 || { echo "install.sh: curl is needed to download certlook" >&2; exit 1; }
    for f in certlook certlook.1; do
        curl -fsSL -o "${tmp}/${f}" "https://github.com/${REPO}/releases/latest/download/${f}"
    done
    from="the latest release"
fi
head -n 1 "${tmp}/certlook" | grep -q bash || { echo "install.sh: the download is not certlook" >&2; exit 1; }

$SUDO mkdir -p "$BIN" "$MAN"
$SUDO install -m 755 "${tmp}/certlook" "${BIN}/certlook"
$SUDO install -m 644 "${tmp}/certlook.1" "${MAN}/certlook.1"
echo "Installed $("${BIN}/certlook" -V | head -n 1) from ${from} into ${PREFIX}"

case ":${PATH}:" in *":${BIN}:"*) ;; *) echo "Note: ${BIN} is not in your PATH; add it to your shell's profile." ;; esac
command -v openssl >/dev/null 2>&1 || echo "Note: certlook needs openssl (macOS has it; on Linux install the package openssl)."
if [[ "$(uname -s)" == Darwin ]] && ! command -v brew >/dev/null 2>&1; then
    echo "Tip: with Homebrew's openssl@3 certlook also checks signatures against intermediate CAs (brew install openssl@3)."
fi
