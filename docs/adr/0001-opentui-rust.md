# ADR 0001: OpenTUI Rust crate for the terminal UI

## Status

Accepted (pre-alpha). Provisional while the client is pre-alpha; revisit if the pinned native ABI or license terms change.

## Context

`gutternet` is meant to be a single, self-contained terminal client. The UI needs text input, scrolling message views, focus handling, resize handling, and a testable event loop without pulling a browser or JavaScript runtime into a security-sensitive messenger.

OpenTUI offers a native Zig renderer (with a versioned, checked C ABI) and official wrappers for multiple languages. For Rust it publishes two crates at the same version:

- `opentui` — safe Rust API, edition 2024, `rust-version = 1.88`, MIT licensed.
- `opentui-sys` — raw bindings and build script for the native library, licensed `MIT AND LGPL-2.1-or-later`.

The Rust crate does **not** build the native library. It expects an extracted release archive whose `opentui.h` matches the bindings; `opentui-sys` checks the header hash (FNV-1a) and fails the build on a mismatch. The directory is passed via `OPENTUI_LIB_DIR`. By default the `static` feature links `libopentui.a`; a shared library (`libopentui.so` on Linux) is also shipped in the archive.

The official native archive statically links a decode-only FFmpeg 9.0.2 build (LGPL-2.1-or-later) for video, even if the application never plays video. OpenTUI documents how to rebuild the library from its release tag without video (`zig build -Dvideo=false`) or to comply with LGPL by shipping the FFmpeg notices and relinking information.

Alternatives considered:

1. **TypeScript OpenTUI core plus a Rust backend over IPC.** Reuses the full JS ecosystem and the reference renderer path, but adds a Node/Bun runtime, IPC boundary, packaging complexity and a second language to the trusted base. It also doubles the process attack surface for a chat client that handles plaintext.
2. **A plain Rust TUI crate.** Smaller native footprint and no C ABI, but gives up OpenTUI's native renderer, widgets, layout engine and headless test harness that the rest of the project intends to use.
3. **Rust with the official OpenTUI Rust crate.** Keeps one language and one binary, pins the native renderer, and avoids JavaScript entirely.

## Decision

- `gt-app` uses the official `opentui = "=0.9.19"` crate with the `tokio` feature and a single binary named `gutternet`.
- The version is pinned exactly (`=0.9.19`) and matched with the native archive of the same version. `.cargo/config.toml` sets `OPENTUI_LIB_DIR` to `vendor/opentui-native`; the native archive is gitignored and fetched locally by `scripts/fetch-opentui.sh`.
- `scripts/fetch-opentui.sh` downloads `opentui-native-v0.9.19-<asset>.zip` from the OpenTUI `v0.9.19` GitHub release, supports linux-x64, linux-arm64 (aarch64), darwin-arm64 and darwin-x64, checks the SHA-256 for linux-x64, extracts into `vendor/opentui-native/`, and accepts `--force` to re-download. CI invokes the same script on Linux x64.
- Link statically by default on Linux (the crate's default `static` feature). No JavaScript runtime is used at build or run time.
- Development works against the extracted release archive. Release packaging builds the native library **without video** from the pinned OpenTUI v0.9.19 source tarball (commit `56d37916b2f37f72271c2b557e18b9221ef5dabd`, SHA-256 `5f0f2d5cd4334d75a6c856454576013701f003c9b74a6bff55c65d67580899b6`) with pinned Zig 0.17.1 (SHA-256 `3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a`), using `scripts/build-opentui-videofree.sh` with `-Dvideo=false -Doptimize=ReleaseFast -Dlibrary-target=x86_64-linux-gnu.2.17`. It installs `vendor/opentui-native-videofree/{libopentui.a,opentui.h}` and refuses libraries containing FFmpeg objects, so the default release (`OPENTUI_MODE=videofree`) does not ship FFmpeg. The fallback `OPENTUI_MODE=official` uses the official archive and ships its `LICENSE-*`, `LICENSE-FFMPEG`, and `FFMPEG-SOURCE.md` notices to satisfy the LGPL relinking requirements. All notices are carried in the release archive under `licenses/opentui/` and `THIRD_PARTY_NOTICES.md`.
- Linux x86_64 is the first supported target for the archive, CI and release packaging (first tagged pre-release `v0.1.0-pre.1`, unsigned and not claimed reproducible); other platforms are not packaged yet and their archive checksums are not pinned.

## Consequences

Positive:

- One Rust codebase and toolchain for protocol, storage, networking and UI; no Node/Bun dependency, no IPC serialization of chat state.
- Well-defined boundary: all FFI and native handle ownership stay inside `opentui`/`opentui-sys`; application code uses the safe API.
- The exact-version pin plus header hash check make accidental version skew a build error rather than a runtime crash.
- Tokio integration matches the async protocol/Tor layers; OpenTUI's test harness can drive screens without a real terminal once UI tests are written.

Costs and risks:

- **MSRV and edition.** OpenTUI 0.9.19 requires Rust 1.88 and edition 2024, which sets the workspace MSRV (`rust-version = "1.88"`).
- **Pre-1.0 and experimental ABI.** The C ABI is version 2 and explicitly experimental; OpenTUI is 0.9.x. Upgrades require coordinated crate + native archive updates and re-testing, not a loose semver range.
- **Native artifacts per platform.** The repository cannot build the native library from the crate; development machines fetch/extract the official archive, while the release scripts build the video-free library from pinned source with pinned Zig on Linux x86_64. `vendor/opentui-native*/` is not committed. The fetch script verifies the linux-x64 checksum; checksums for the other three official assets still need to be pinned, and fetching relies on GitHub TLS plus the build-time header hash check.
- **FFmpeg license burden.** The official archive embeds decode-only FFmpeg under LGPL-2.1-or-later. Shipping it without the corresponding notices/source/relink information would be a license violation. The default release path now builds the native library without video via `scripts/build-opentui-videofree.sh`, and `scripts/verify-release.sh` checks that a video-free package carries no `LICENSE-FFMPEG` and that its binary contains no FFmpeg source paths. The `OPENTUI_MODE=official` fallback still embeds FFmpeg and must ship `LICENSE-FFMPEG` and `FFMPEG-SOURCE.md`; this is compliance work, not a legal review.
- **Native code in the trusted base.** The renderer is native (Zig/C/C++/FFmpeg when present) and receives terminal input and draws plaintext. It must be treated as security-relevant and updated promptly; this is part of why the no-video build is preferred.
- **License notices.** OpenTUI's native archive includes Yoga (MIT), Zig runtime (MIT), LLVM libc++ (Apache-2.0 WITH LLVM-exception), and on other targets MinGW/gdtoa; release packaging carries the relevant `LICENSE-*` files under `licenses/opentui/` even without FFmpeg and documents them in `THIRD_PARTY_NOTICES.md`.
- **Known gaps.** The regular test CI uses the official archive, while `.github/workflows/release.yml` builds the video-free library on Ubuntu 24.04 and runs packaging checks (`scripts/verify-release.sh`); the OpenTUI client has automated UI and local UI+backend flows in `gt-app`. Still missing: checksums for non-linux-x64 archives, signed/reproducible release artifacts, and the first GitHub Actions run/direct-Tor fresh-install verification of the opt-in real-Tor E2E workflow (ignored tests and a manual/nightly workflow now exist; local Snowflake validation passed). Local packaging verification passed on Ubuntu 26.04, but official artifacts are built on Ubuntu 24.04.
