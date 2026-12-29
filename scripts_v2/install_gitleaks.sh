#!/usr/bin/env bash
set -euo pipefail
test "$#" -eq 1
mkdir "$1"
cd "$1"
version=8.24.3
archive="gitleaks_${version}_linux_x64.tar.gz"
checksums="gitleaks_${version}_checksums.txt"
release="https://github.com/gitleaks/gitleaks/releases/download/v${version}"
curl --fail --silent --show-error --location --output "$archive" "$release/$archive"
curl --fail --silent --show-error --location --output "$checksums" "$release/$checksums"
grep -F "  $archive" "$checksums" | sha256sum --strict --check --status
tar -xzf "$archive" gitleaks
