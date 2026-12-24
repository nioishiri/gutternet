#!/usr/bin/env bash
# Verify the assembled Linux x86_64 release archive and its extracted tree.
# Run after scripts/package-release.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"$/\1/p' "${ROOT}/Cargo.toml" | head -1)}"
NAME="gutternet-${VERSION}-linux-x64"
STAGE="${1:-${ROOT}/dist/${NAME}}"
ARCHIVE="${ROOT}/dist/${NAME}.tar.gz"
TOR_VERSION="0.4.9.18"
LYREBIRD_VERSION="0.10.0"

fail() {
  echo "verify-release: $*" >&2
  exit 1
}

[[ -d "${STAGE}" ]] || fail "missing stage directory ${STAGE}"
[[ -f "${ARCHIVE}" ]] || fail "missing archive ${ARCHIVE}"
[[ -f "${ROOT}/dist/SHA256SUMS" ]] || fail "missing ${ROOT}/dist/SHA256SUMS"

for required in \
  gutternet gutternet-relay LICENSE README.md README.ru.md THIRD_PARTY_NOTICES.md \
  RELEASE_NOTES.md SHA256SUMS \
  licenses/tor/GPL-3.0.txt licenses/tor/lyrebird.txt \
  tor/tor tor/geoip tor/geoip6 tor/libcrypto.so.3 tor/libssl.so.3 tor/libevent-2.1.so.7 \
  tor/pluggable_transports/lyrebird; do
  [[ -f "${STAGE}/${required}" ]] || fail "missing ${required}"
done
[[ -x "${STAGE}/gutternet" ]] || fail "gutternet is not executable"
[[ -x "${STAGE}/gutternet-relay" ]] || fail "gutternet-relay is not executable"
[[ -x "${STAGE}/tor/tor" ]] || fail "tor/tor is not executable"
[[ -x "${STAGE}/tor/pluggable_transports/lyrebird" ]] || fail "lyrebird is not executable"
[[ -s "${STAGE}/tor/geoip" ]] || fail "tor/geoip is empty"
[[ -s "${STAGE}/tor/geoip6" ]] || fail "tor/geoip6 is empty"
[[ -d "${STAGE}/licenses/opentui" ]] || fail "missing OpenTUI notices"
[[ -d "${STAGE}/licenses/tor" ]] || fail "missing Tor notices"
[[ -n "$(find "${STAGE}/licenses/opentui" -type f -print -quit)" ]] || fail "empty OpenTUI notices"
[[ -n "$(find "${STAGE}/licenses/tor" -type f -print -quit)" ]] || fail "empty Tor notices"

# Internal and external checksums.
(
  cd "${STAGE}"
  sha256sum -c SHA256SUMS >/dev/null
) || fail "internal SHA256SUMS mismatch"
(
  cd "${ROOT}/dist"
  grep "  ${NAME}.tar.gz$" SHA256SUMS >/dev/null
  sha256sum -c <(grep "  ${NAME}.tar.gz$" SHA256SUMS) >/dev/null
) || fail "archive checksum mismatch"

# The archive must extract cleanly with the same checksums.
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
tar -xzf "${ARCHIVE}" -C "${tmp}"
(
  cd "${tmp}/${NAME}"
  sha256sum -c SHA256SUMS >/dev/null
) || fail "extracted archive checksum mismatch"
diff -qr "${STAGE}" "${tmp}/${NAME}" >/dev/null || fail "archive tree differs from stage"

# Version strings.
got="$("${STAGE}/gutternet" --version)"
[[ "${got}" == *" ${VERSION}" ]] || fail "gutternet --version was '${got}'"
got="$("${STAGE}/gutternet-relay" --version)"
[[ "${got}" == *" ${VERSION}" ]] || fail "gutternet-relay --version was '${got}'"
got="$(LD_LIBRARY_PATH="${STAGE}/tor" "${STAGE}/tor/tor" --version | head -1)"
[[ "${got}" == *"${TOR_VERSION}"* ]] || fail "tor --version was '${got}'"
got="$("${STAGE}/tor/pluggable_transports/lyrebird" --version | head -1)"
[[ "${got}" == "lyrebird ${LYREBIRD_VERSION}" ]] || fail "lyrebird --version was '${got}'"

# No binaries may need libopentui, FFmpeg or unresolved shared libraries.
for bin in gutternet gutternet-relay; do
  if ldd "${STAGE}/${bin}" 2>&1 | grep -q 'not found'; then
    ldd "${STAGE}/${bin}" >&2
    fail "${bin} has unresolved shared libraries"
  fi
done
if LD_LIBRARY_PATH="${STAGE}/tor" ldd "${STAGE}/tor/tor" 2>&1 | grep -q 'not found'; then
  LD_LIBRARY_PATH="${STAGE}/tor" ldd "${STAGE}/tor/tor" >&2
  fail "tor/tor has unresolved shared libraries"
fi
if ldd "${STAGE}/tor/pluggable_transports/lyrebird" 2>&1 | grep -q 'not found'; then
  ldd "${STAGE}/tor/pluggable_transports/lyrebird" >&2
  fail "lyrebird has unresolved shared libraries"
fi
# The client statically links OpenTUI and only needs glibc runtime libraries.
unexpected="$(ldd "${STAGE}/gutternet" \
  | awk '{print $1}' \
  | awk -F/ '{print $NF}' \
  | grep -Ev '^(linux-vdso\.so|libm\.so|libgcc_s\.so|libc\.so|ld-linux)' || true)"
[[ -z "${unexpected}" ]] || fail "gutternet has unexpected shared libraries: ${unexpected}"

# A video-free package carries no FFmpeg notices and must not embed FFmpeg paths.
if [[ ! -f "${STAGE}/licenses/opentui/LICENSE-FFMPEG" ]]; then
  if strings -a "${STAGE}/gutternet" | grep -Eq 'src/libav(codec|format)/|libav(codec|format)\.so'; then
    fail "video-free gutternet still contains FFmpeg paths"
  fi
else
  [[ -f "${STAGE}/licenses/opentui/FFMPEG-SOURCE.md" ]] || fail "missing FFMPEG-SOURCE.md in official-archive mode"
fi

# The binaries must not need a tor executable or Rust toolchain in PATH.
clean_tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}" "${clean_tmp}"' EXIT
env -i HOME="${clean_tmp}" PATH="/nonexistent" "${STAGE}/gutternet" --version >/dev/null
env -i HOME="${clean_tmp}" PATH="/nonexistent" "${STAGE}/gutternet-relay" --version >/dev/null
env -i HOME="${clean_tmp}" PATH="/nonexistent" LD_LIBRARY_PATH="${STAGE}/tor" \
  "${STAGE}/tor/tor" --version >/dev/null
env -i HOME="${clean_tmp}" PATH="/nonexistent" \
  "${STAGE}/tor/pluggable_transports/lyrebird" --version >/dev/null

echo "verify-release: OK (${NAME}, Tor ${TOR_VERSION}, lyrebird ${LYREBIRD_VERSION})"
