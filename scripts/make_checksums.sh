#!/usr/bin/env bash
# Generate SHA256SUMS for tracked files (release preparation; signing is a separate HackNyang policy).
set -euo pipefail
cd "$(dirname "$0")/.."
git ls-files -z ':!SHA256SUMS' | xargs -0 sha256sum > SHA256SUMS
echo "SHA256SUMS written ($(wc -l < SHA256SUMS) files)"
