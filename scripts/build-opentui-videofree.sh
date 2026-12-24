#!/usr/bin/env bash
# Build the pinned OpenTUI native library without FFmpeg/video support.
#
# The official OpenTUI archive statically links a decode-only FFmpeg build
# (LGPL-2.1-or-later). Releases build the same OpenTUI tag with -Dvideo=false
# from source so the shipped client does not contain FFmpeg.
#
# Usage: ./scripts/build-opentui-videofree.sh [--force]
set -euo pipefail

OPENTUI_VERSION="0.9.19"
OPENTUI_TAG_COMMIT="56d37916b2f37f72271c2b557e18b9221ef5dabd"
OPENTUI_SOURCE_URL="https://codeload.github.com/anomalyco/opentui/tar.gz/refs/tags/v${OPENTUI_VERSION}"
OPENTUI_SOURCE_SHA256="5f0f2d5cd4334d75a6c856454576013701f003c9b74a6bff55c65d67580899b6"

ZIG_VERSION="0.17.1"
ZIG_URL="https://ziglang.org/download/${ZIG_VERSION}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz"
ZIG_SHA256="3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${OPENTUI_VIDEOFREE_BUILD_DIR:-${ROOT}/vendor/opentui-build}"
DEST="${ROOT}/vendor/opentui-native-videofree"
FORCE="${1:-}"

if [[ "$(uname -s):$(uname -m)" != "Linux:x86_64" ]]; then
  echo "The video-free OpenTUI build is currently pinned for Linux x86_64 only." >&2
  exit 1
fi

if [[ -f "${DEST}/libopentui.a" && -f "${DEST}/opentui.h" && "${FORCE}" != "--force" ]]; then
  echo "Video-free OpenTUI ${OPENTUI_VERSION} library already present in ${DEST} (use --force to rebuild)."
  exit 0
fi

sha256_of() {
  sha256sum "$1" | awk '{print $1}'
}

mkdir -p "${BUILD_DIR}"
source_archive="${BUILD_DIR}/opentui-${OPENTUI_VERSION}.tar.gz"
if [[ ! -f "${source_archive}" ]]; then
  echo "Downloading OpenTUI ${OPENTUI_VERSION} source"
  curl --fail --location --retry 3 --output "${source_archive}" "${OPENTUI_SOURCE_URL}"
fi
actual="$(sha256_of "${source_archive}")"
if [[ "${actual}" != "${OPENTUI_SOURCE_SHA256}" ]]; then
  echo "Checksum mismatch for ${source_archive}" >&2
  echo "expected ${OPENTUI_SOURCE_SHA256}" >&2
  echo "actual   ${actual}" >&2
  exit 1
fi

zig_archive="${BUILD_DIR}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz"
if [[ ! -f "${zig_archive}" ]]; then
  echo "Downloading Zig ${ZIG_VERSION}"
  curl --fail --location --retry 3 --output "${zig_archive}" "${ZIG_URL}"
fi
actual="$(sha256_of "${zig_archive}")"
if [[ "${actual}" != "${ZIG_SHA256}" ]]; then
  echo "Checksum mismatch for ${zig_archive}" >&2
  echo "expected ${ZIG_SHA256}" >&2
  echo "actual   ${actual}" >&2
  exit 1
fi

zig_dir="${BUILD_DIR}/zig-x86_64-linux-${ZIG_VERSION}"
if [[ ! -x "${zig_dir}/zig" ]]; then
  rm -rf "${zig_dir}"
  tar -xJf "${zig_archive}" -C "${BUILD_DIR}"
fi

src_dir="${BUILD_DIR}/opentui-${OPENTUI_VERSION}"
if [[ ! -f "${src_dir}/packages/native/build.zig" ]]; then
  rm -rf "${src_dir}"
  mkdir -p "${src_dir}"
  tar -xzf "${source_archive}" -C "${src_dir}" --strip-components=1
fi

(
  cd "${src_dir}/packages/native"
  sh scripts/prepare-zig-deps.sh
  # The pinned target keeps the archive usable on older glibc (2.17 baseline).
  PATH="${zig_dir}:${PATH}" zig build -Dvideo=false -Doptimize=ReleaseFast \
    -Dlibrary-target=x86_64-linux-gnu.2.17
)

lib_dir="${src_dir}/packages/native/lib/x86_64-linux"
if [[ ! -f "${lib_dir}/libopentui.a" || ! -f "${lib_dir}/opentui.h" ]]; then
  echo "Expected build outputs missing in ${lib_dir}" >&2
  exit 1
fi

# Guard against accidentally shipping a video-enabled archive.
if ar t "${lib_dir}/libopentui.a" | grep -q '\.cache/ffmpeg/'; then
  echo "Refusing to use ${lib_dir}/libopentui.a: it still contains FFmpeg objects" >&2
  exit 1
fi

rm -rf "${DEST}"
mkdir -p "${DEST}"
cp "${lib_dir}/libopentui.a" "${lib_dir}/opentui.h" "${DEST}/"
sha256sum "${DEST}/libopentui.a" "${DEST}/opentui.h"
echo "Video-free OpenTUI ${OPENTUI_VERSION} (commit ${OPENTUI_TAG_COMMIT}) installed to ${DEST}"
