# Third-party notices

GutterNet itself is licensed under the GNU Affero General Public License v3.0 or
later (AGPL-3.0-or-later); see `LICENSE` and the source repository at
<https://github.com/nioishiri/gutternet>. Release archives bundle the
third-party components below under their own licenses. Full license texts are
provided in the `licenses/` directory inside the release archive (the repository
does not commit third-party binaries or their license files; build scripts fetch
them from the pinned upstream releases).

## OpenTUI 0.9.19 native library

The `gutternet` client statically links the OpenTUI native renderer at version
0.9.19 (tag `v0.9.19`, commit `56d37916b2f37f72271c2b557e18b9221ef5dabd`).

- Release archives build the native library from source with `-Dvideo=false`
  using Zig 0.17.1, so FFmpeg is **not** included in the client.
- Components compiled into the video-free library include OpenTUI (MIT), Yoga
  (MIT), the Zig runtime (MIT), LLVM libc++ (Apache-2.0 WITH
  LLVM-exception), Ghostty/uucode/Unicode tables, Little CMS 2 (MIT), libwebp
  (BSD-3-Clause with patent grant), stb (MIT/public domain), Wuffs
  (Apache-2.0), and zlib. The official OpenTUI archive also carries MinGW-w64
  and gdtoa notices.
- License texts are in `licenses/opentui/` in the archive, taken from the
  official `opentui-native-v0.9.19-linux-x64.zip` release archive.
- If a build falls back to the official OpenTUI archive (`OPENTUI_MODE=official`
  in `scripts/package-release.sh`), that archive statically embeds a
  decode-only FFmpeg 9.0.2 build under LGPL-2.1-or-later. Such a package must
  and does include `licenses/opentui/LICENSE-FFMPEG` and
  `licenses/opentui/FFMPEG-SOURCE.md` with the exact FFmpeg source and
  relinking information. The default release path builds without video and
  does not include either file.

## Tor runtime and lyrebird pluggable transport

Release archives bundle the unmodified `tor` binary and libraries plus the
unmodified `lyrebird` pluggable-transport binary from the Tor Project's
official **tor-expert-bundle 16.0.4** for Linux x86_64, which contains
Tor 0.4.9.18 and `lyrebird` 0.10.0:

- Archive: `tor-expert-bundle-linux-x86_64-16.0.4.tar.gz`
- SHA-256: `a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7`
  (from the Tor Project's signed `sha256sums-signed-build.txt` for 16.0.4)
- Contents shipped by GutterNet: `tor/tor`, `tor/libcrypto.so.3`,
  `tor/libssl.so.3`, `tor/libevent-2.1.so.7`, `tor/geoip`, `tor/geoip6`, and
  the unmodified pluggable transport `tor/pluggable_transports/lyrebird`
  (lyrebird 0.10.0, from the same expert-bundle archive). `lyrebird`
  implements Tor pluggable transports including Snowflake, obfs4, WebTunnel
  and meek_lite (plus obfs2/obfs3/scramblesuit). The upstream bundle's
  `conjure-client` pluggable transport is **not** shipped or wired into the
  client.
- Notices: the expert-bundle `tor` binary is built in GPL mode and identifies
  itself as GPLv3; Tor's upstream source is distributed under the 3-clause BSD
  license (see `licenses/tor/tor.txt`), and the bundle also carries GPL-mode
  code. The archive ships the full GPLv3 text as
  `licenses/tor/GPL-3.0.txt`. The bundled OpenSSL libraries are Apache-2.0
  (`licenses/tor/openssl.txt`) and libevent is BSD-3-Clause
  (`licenses/tor/libevent.txt`). `geoip`/`geoip6` are distributed under
  CC BY-SA 4.0 as noted in `licenses/tor/tor.txt`. The full third-party
  license/notice bundle for `lyrebird` is shipped as
  `licenses/tor/lyrebird.txt`, copied from the archive's upstream
  `docs/lyrebird.txt`.
- Corresponding Source for Tor 0.4.9.18 is available from the Tor Project at
  <https://dist.torproject.org/tor-0.4.9.18.tar.gz>; the Tor Browser build
  scripts matching the expert bundle are at
  <https://gitlab.torproject.org/tpo/applications/tor-browser-build>.
  `tor/tor` is shipped unmodified from the upstream expert bundle.
  `lyrebird` 0.10.0 is shipped unmodified from the same archive; its upstream
  project and source are at
  <https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird>.
- The Tor binary is dynamically linked against standard system libraries
  (glibc, zlib); its OpenSSL and libevent libraries are bundled under `tor/`
  and located by `gt-tor` for the Tor child process only. `lyrebird` is a
  third-party Go binary dynamically linked against system libraries
  (glibc/resolv/pthread); it is shipped under `tor/pluggable_transports/` and
  located by `gt-tor` for the Tor client process when bridges are configured.

Tor and `lyrebird` security updates require a new GutterNet release with a new
pinned bundle; see `docs/ARCHITECTURE.md`,
`docs/adr/0002-tor-backend.md` and
`docs/adr/0004-bridges-pluggable-transports.md`.

## Rust dependencies

The `gutternet` and `gutternet-relay` binaries are built from the Rust crates
pinned in `Cargo.lock`; those dependencies remain under their respective
licenses and copyright notices. See the repository `Cargo.toml`/`Cargo.lock`
for the exact versions and upstream projects.
