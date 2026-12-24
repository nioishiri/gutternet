#!/usr/bin/env bash
# Fetch the pinned, unmodified Tor runtime shipped in release archives.
#
# The archive is the official Tor Project `tor-expert-bundle` for Linux x86_64
# (Tor Browser 16.0.4, Tor 0.4.9.18). Its SHA-256 comes from the Tor Project's
# signed `sha256sums-signed-build.txt` for that release.
#
# The archive contains the `tor` binary, its shared libraries (OpenSSL and
# libevent), geoip files, pluggable transports and license notices. GutterNet
# ships the Tor runtime, its libraries, geoip files, the unmodified `lyrebird`
# pluggable transport (used for Tor bridges) and the notices for those
# components. `conjure-client` is not shipped.
#
# Usage: ./scripts/fetch-tor.sh [--force]
set -euo pipefail

TOR_BUNDLE_VERSION="16.0.4"
TOR_VERSION="0.4.9.18"
LYREBIRD_VERSION="0.10.0"
ASSET="tor-expert-bundle-linux-x86_64-${TOR_BUNDLE_VERSION}.tar.gz"
ASSET_SHA256="a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7"
PRIMARY_URL="https://dist.torproject.org/torbrowser/${TOR_BUNDLE_VERSION}/${ASSET}"
FALLBACK_URL="https://cdimage.debian.org/mirror/torproject.org/dist/torbrowser/${TOR_BUNDLE_VERSION}/${ASSET}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${ROOT}/vendor/tor-native"
DOWNLOAD_DIR="${ROOT}/vendor/tor-download"
FORCE="${1:-}"

if [[ "$(uname -s):$(uname -m)" != "Linux:x86_64" ]]; then
  echo "The pinned Tor runtime is Linux x86_64 only." >&2
  exit 1
fi

marker="${DEST}/VERSION"
expected_marker="tor ${TOR_VERSION} (tor-expert-bundle ${TOR_BUNDLE_VERSION}, sha256 ${ASSET_SHA256})"
if [[ "${FORCE}" != "--force" && -f "${marker}" && -x "${DEST}/tor/tor" && -f "${DEST}/tor/geoip" && -f "${DEST}/tor/geoip6" ]] \
  && [[ -x "${DEST}/tor/pluggable_transports/lyrebird" && -f "${DEST}/licenses/lyrebird.txt" ]] \
  && [[ "$(cat "${marker}")" == "${expected_marker}" ]]; then
  echo "Pinned Tor ${TOR_VERSION} runtime already present in ${DEST} (use --force to re-download)."
  exit 0
fi

mkdir -p "${DOWNLOAD_DIR}"
archive="${DOWNLOAD_DIR}/${ASSET}"
if [[ -f "${archive}" ]] && [[ "$(sha256sum "${archive}" | awk '{print $1}')" != "${ASSET_SHA256}" ]]; then
  rm -f "${archive}"
fi
if [[ ! -f "${archive}" ]]; then
  echo "Downloading ${ASSET}"
  if ! curl --fail --location --retry 3 --connect-timeout 20 --output "${archive}.part" "${PRIMARY_URL}"; then
    echo "Primary Tor Project download failed; trying mirror"
    curl --fail --location --retry 3 --connect-timeout 20 --output "${archive}.part" "${FALLBACK_URL}"
  fi
  mv "${archive}.part" "${archive}"
fi

actual="$(sha256sum "${archive}" | awk '{print $1}')"
if [[ "${actual}" != "${ASSET_SHA256}" ]]; then
  echo "Checksum mismatch for ${archive}" >&2
  echo "expected ${ASSET_SHA256}" >&2
  echo "actual   ${actual}" >&2
  exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
tar -xzf "${archive}" -C "${tmp}"

src_tor_dir="${tmp}/tor"
if [[ ! -x "${src_tor_dir}/tor" ]]; then
  echo "Unexpected tor-expert-bundle layout: missing tor/tor" >&2
  exit 1
fi
for f in libcrypto.so.3 libssl.so.3 libevent-2.1.so.7; do
  if [[ ! -f "${src_tor_dir}/${f}" ]]; then
    echo "Unexpected tor-expert-bundle layout: missing tor/${f}" >&2
    exit 1
  fi
done
for f in geoip geoip6; do
  if [[ ! -f "${tmp}/data/${f}" ]]; then
    echo "Unexpected tor-expert-bundle layout: missing data/${f}" >&2
    exit 1
  fi
done
if [[ ! -x "${src_tor_dir}/pluggable_transports/lyrebird" ]]; then
  echo "Unexpected tor-expert-bundle layout: missing tor/pluggable_transports/lyrebird" >&2
  exit 1
fi
if [[ ! -f "${tmp}/docs/lyrebird.txt" ]]; then
  echo "Unexpected tor-expert-bundle layout: missing docs/lyrebird.txt" >&2
  exit 1
fi

stage="${tmp}/stage"
mkdir -p "${stage}/tor/pluggable_transports" "${stage}/licenses"
install -m 0755 "${src_tor_dir}/tor" "${stage}/tor/tor"
for lib in "${src_tor_dir}"/*.so*; do
  [[ -f "${lib}" ]] || continue
  install -m 0644 "${lib}" "${stage}/tor/$(basename "${lib}")"
done
install -m 0644 "${tmp}/data/geoip" "${stage}/tor/geoip"
install -m 0644 "${tmp}/data/geoip6" "${stage}/tor/geoip6"
install -m 0755 "${src_tor_dir}/pluggable_transports/lyrebird" \
  "${stage}/tor/pluggable_transports/lyrebird"
for doc in tor.txt libevent.txt openssl.txt lyrebird.txt; do
  if [[ ! -f "${tmp}/docs/${doc}" ]]; then
    echo "Unexpected tor-expert-bundle layout: missing docs/${doc}" >&2
    exit 1
  fi
  cp "${tmp}/docs/${doc}" "${stage}/licenses/${doc}"
  chmod 0644 "${stage}/licenses/${doc}"
done

version_line="$(LD_LIBRARY_PATH="${stage}/tor" "${stage}/tor/tor" --version | head -1)"
if [[ "${version_line}" != *"Tor version ${TOR_VERSION}"* ]]; then
  echo "Unexpected bundled Tor version: ${version_line}" >&2
  exit 1
fi
lyrebird_line="$("${stage}/tor/pluggable_transports/lyrebird" --version 2>&1 | head -1)"
if [[ "${lyrebird_line}" != "lyrebird ${LYREBIRD_VERSION}" ]]; then
  echo "Unexpected bundled lyrebird version: ${lyrebird_line}" >&2
  exit 1
fi

rm -rf "${DEST}"
mkdir -p "${DEST}"
cp -a "${stage}/tor" "${stage}/licenses" "${DEST}/"
printf '%s\n' "${expected_marker}" > "${DEST}/VERSION"
echo "Tor ${TOR_VERSION} runtime installed to ${DEST} (${version_line}; ${lyrebird_line})"
