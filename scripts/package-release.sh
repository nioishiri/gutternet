#!/usr/bin/env bash
# Build and assemble the self-contained Linux x86_64 release archive.
#
# Output:
#   dist/gutternet-<version>-linux-x64/          extracted directory
#   dist/gutternet-<version>-linux-x64.tar.gz    archive
#   dist/SHA256SUMS                              archive checksum
#
# Environment:
#   OPENTUI_MODE=videofree  build OpenTUI from source without FFmpeg (default)
#   OPENTUI_MODE=official   use the official OpenTUI archive (includes FFmpeg;
#                           ships LGPL notices and relinking information)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OPENTUI_MODE="${OPENTUI_MODE:-videofree}"

if [[ "$(uname -s):$(uname -m)" != "Linux:x86_64" ]]; then
  echo "Release packaging is currently limited to Linux x86_64." >&2
  exit 1
fi

if [[ "${OPENTUI_MODE}" != "videofree" && "${OPENTUI_MODE}" != "official" ]]; then
  echo "OPENTUI_MODE must be 'videofree' or 'official', got '${OPENTUI_MODE}'" >&2
  exit 1
fi

VERSION="${VERSION:-$(sed -n 's/^version = "\(.*\)"$/\1/p' "${ROOT}/Cargo.toml" | head -1)}"
if [[ -z "${VERSION}" ]]; then
  echo "Could not determine workspace version from Cargo.toml" >&2
  exit 1
fi

if ! command -v cargo >/dev/null 2>&1; then
  # shellcheck disable=SC1091
  [[ -f "${HOME}/.cargo/env" ]] && source "${HOME}/.cargo/env"
fi

bash "${ROOT}/scripts/fetch-opentui.sh"
bash "${ROOT}/scripts/fetch-tor.sh"
if [[ "${OPENTUI_MODE}" == "videofree" ]]; then
  bash "${ROOT}/scripts/build-opentui-videofree.sh"
  export OPENTUI_LIB_DIR="${ROOT}/vendor/opentui-native-videofree"
else
  export OPENTUI_LIB_DIR="${ROOT}/vendor/opentui-native"
fi

# opentui-sys does not emit rerun-if-env-changed for OPENTUI_LIB_DIR, so make
# sure a cached build against a different OpenTUI archive cannot leak in.
(
  cd "${ROOT}"
  cargo clean -p opentui-sys --release
)

(
  cd "${ROOT}"
  cargo build --release --locked -p gt-app -p gt-relay
)

NAME="gutternet-${VERSION}-linux-x64"
DIST="${ROOT}/dist"
STAGE="${DIST}/${NAME}"
rm -rf "${STAGE}"
mkdir -p "${STAGE}/tor" "${STAGE}/licenses/opentui" "${STAGE}/licenses/tor" "${STAGE}/docs"

install -m 0755 "${ROOT}/target/release/gutternet" "${STAGE}/gutternet"
install -m 0755 "${ROOT}/target/release/gutternet-relay" "${STAGE}/gutternet-relay"
cp -a "${ROOT}/vendor/tor-native/tor/." "${STAGE}/tor/"
cp -a "${ROOT}/vendor/tor-native/licenses/." "${STAGE}/licenses/tor/"
cp "${ROOT}/licenses/GPL-3.0.txt" "${STAGE}/licenses/tor/GPL-3.0.txt"

cp "${ROOT}/LICENSE" "${STAGE}/LICENSE"
cp "${ROOT}/README.md" "${ROOT}/README.ru.md" "${STAGE}/"
cp "${ROOT}/AGENTS.md" "${ROOT}/CONTRIBUTING.md" "${ROOT}/SECURITY.md" "${STAGE}/"
cp -a "${ROOT}/docs/." "${STAGE}/docs/"
cp "${ROOT}/THIRD_PARTY_NOTICES.md" "${STAGE}/"
RELEASE_NOTES="${ROOT}/docs/releases/v${VERSION}.md"
if [[ -f "${RELEASE_NOTES}" ]]; then
  cp "${RELEASE_NOTES}" "${STAGE}/RELEASE_NOTES.md"
fi

# OpenTUI and bundled native-library notices.
for path in "${ROOT}"/vendor/opentui-native/LICENSE* \
            "${ROOT}"/vendor/opentui-native/AUTHORS* \
            "${ROOT}"/vendor/opentui-native/PATENTS*; do
  [[ -f "${path}" ]] || continue
  base="$(basename "${path}")"
  if [[ "${OPENTUI_MODE}" == "videofree" && "${base}" == *FFMPEG* ]]; then
    continue
  fi
  cp "${path}" "${STAGE}/licenses/opentui/${base}"
done
if [[ "${OPENTUI_MODE}" == "official" ]]; then
  cp "${ROOT}/vendor/opentui-native/FFMPEG-SOURCE.md" "${STAGE}/licenses/opentui/"
fi

# Checksums of the extracted tree.
(
  cd "${STAGE}"
  find . -type f ! -name SHA256SUMS -print0 \
    | sort -z \
    | xargs -0 sha256sum > SHA256SUMS
)

tar -C "${DIST}" -czf "${DIST}/${NAME}.tar.gz" "${NAME}"
(
  cd "${DIST}"
  sha256sum "${NAME}.tar.gz" > SHA256SUMS
)

echo "Created ${DIST}/${NAME}.tar.gz"
cat "${DIST}/SHA256SUMS"
