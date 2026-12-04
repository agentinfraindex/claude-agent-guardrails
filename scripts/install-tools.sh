#!/usr/bin/env bash
# Pinned tools with release SHA-256 verification; no elevated privileges needed.
set -euo pipefail
dest="${1:-.tools}"
mkdir -p "$dest"
cd "$dest"
os="$(uname -s)"
arch="$(uname -m)"
case "$os" in Darwin|Linux) ;; *) echo 'Supported systems: Darwin and Linux.' >&2; exit 1 ;; esac
case "$arch" in arm64|aarch64) arch=arm64; opa_arch=arm64; leaks_arch=arm64 ;; x86_64) opa_arch=amd64; leaks_arch=x64 ;; *) exit 1 ;; esac
verify() {
  if command -v sha256sum > /dev/null; then sha256sum -c -; else shasum -a 256 -c -; fi
}
archive="conftest_0.71.1_${os}_${arch}.tar.gz"
base=https://github.com/open-policy-agent/conftest/releases/download/v0.71.1
curl -fsSL "$base/$archive" -o "$archive"
curl -fsSL "$base/checksums.txt" -o conftest-checksums.txt
line="$(awk -v file="$archive" '$2 == file {print}' conftest-checksums.txt)"
test -n "$line"
printf '%s\n' "$line" | verify
tar -xzf "$archive" conftest
lower_os="$(printf '%s' "$os" | tr '[:upper:]' '[:lower:]')"
asset="opa_${lower_os}_${opa_arch}_static"
base=https://github.com/open-policy-agent/opa/releases/download/v1.21.1
curl -fsSL "$base/$asset" -o "$asset"
curl -fsSL "$base/$asset.sha256" -o opa.sha256
printf '%s  %s\n' "$(awk '{print $1}' opa.sha256)" "$asset" | verify
mv "$asset" opa
chmod +x opa
archive="gitleaks_8.30.1_${lower_os}_${leaks_arch}.tar.gz"
base=https://github.com/gitleaks/gitleaks/releases/download/v8.30.1
curl -fsSL "$base/$archive" -o "$archive"
curl -fsSL "$base/gitleaks_8.30.1_checksums.txt" -o gitleaks-checksums.txt
line="$(awk -v file="$archive" '$2 == file {print}' gitleaks-checksums.txt)"
test -n "$line"
printf '%s\n' "$line" | verify
tar -xzf "$archive" gitleaks
rm -f ./*.tar.gz ./*checksums.txt opa.sha256
./conftest --version
./opa version
./gitleaks version
