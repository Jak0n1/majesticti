#!/usr/bin/env bash
# Installs or updates MajesticTI from this archive (Ubuntu 24.04):  sudo ./install.sh
# The work is done by files/majesticti — the same tool that ends up in /usr/local/bin.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
exec bash "$here/files/majesticti" _install "$here" "$@"
