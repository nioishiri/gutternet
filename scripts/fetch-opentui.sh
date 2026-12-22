#!/usr/bin/env bash
# Fetch the pinned OpenTUI native library matching the `opentui` crate version.
# Usage: ./scripts/fetch-opentui.sh [--force]
set -euo pipefail

VERSION="0.9.19"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${ROOT}/vendor/opentui-native"
FORCE="${1:-}"

if [[ -f "${DEST}/libopentui.a" || -f "${DEST}/libopentui.so" || -f "${DEST}/opentui.lib" || -f "${DEST}/libopentui.dylib" ]] && [[ "${FORCE}" != "--force" ]]; then
  echo "OpenTUI native library already present in ${DEST} (use --force to re-download)."
  exit 0
fi

os="$(uname -s)"
arch="$(uname -m)"
case "${os}:${arch}" in
  Linux:x86_64)  asset="linux-x64" ;;
  Linux:aarch64|Linux:arm64) asset="linux-arm64" ;;
  Darwin:arm64)  asset="darwin-arm64" ;;
  Darwin:x86_64) asset="darwin-x64" ;;
  *)
    echo "Unsupported platform ${os}/${arch}. Supported release archives: linux-x64, linux-arm64, darwin-arm64, darwin-x64." >&2
    echo "See https://github.com/anomalyco/opentui/releases/tag/v${VERSION}" >&2
    exit 1
    ;;
esac

url="https://github.com/anomalyco/opentui/releases/download/v${VERSION}/opentui-native-v${VERSION}-${asset}.zip"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
echo "Downloading ${url}"
curl --fail --location --retry 3 --output "${tmp}/opentui-native.zip" "${url}"

# Checksums are recorded for the archive used in CI (Linux x64). Other platforms
# are fetched from the official pinned release and still require a matching
# crate/native version (the build verifies opentui.h).
if [[ "${asset}" == "linux-x64" ]]; then
  expected="0605fc5730ecfbd6a115ae339e1a149c03f6f65df0e3b47304d502f3110d90f3"
  actual="$(sha256sum "${tmp}/opentui-native.zip" | awk '{print $1}')"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "Checksum mismatch for ${url}" >&2
    echo "expected ${expected}" >&2
    echo "actual   ${actual}" >&2
    exit 1
  fi
fi

rm -rf "${DEST}"
mkdir -p "${DEST}"
unzip -q "${tmp}/opentui-native.zip" -d "${DEST}"
echo "OpenTUI ${VERSION} (${asset}) extracted to ${DEST}"
