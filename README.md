# Aether Next

A lightweight **Desktop (Windows / Tauri + React)** and **Android (Kotlin / WebView + React)** GUI shell built around the official prebuilt **[CluvexStudio/Aether](https://github.com/CluvexStudio/Aether)** core (`v2.5.0`).

Aether Next acts strictly as a user-friendly frontend shell for the official upstream engine—it does not maintain a forked tunnel core.

## Core Architecture

- **Pinned Official Core (`packaging/core-version.json`)**: Core binaries and sidecar pluggable transports (`aether.exe` / `libaether.so`, `lyrebird` / `liblyrebird.so`, `psiphon-tunnel-core` / `libpsiphon.so`, and official `LICENSES/`) are downloaded from pinned official `CluvexStudio/Aether` GitHub release assets and verified against SHA-256 digests (`SHA256SUMS.txt`).
- **Update Policy**:
  - **GUI (`deathline94/aether-next`)**: Checks for updates on startup and supports inline download & installation.
  - **Official Core (`CluvexStudio/Aether`)**: Checks upstream releases on startup against the bundled `aether --version` and displays an informational notice with a link to the official release page. Core binaries are **never** auto-updated independently of a tested Aether Next release.
- **Desktop (`apps/desktop/`)**: Windows Tauri v2 + React shell running `aether.exe` in **System Proxy (WinINET)** or **Proxy Only** mode.
- **Android (`apps/android/`)**: Kotlin + WebView + React shell running `libaether.so` (plus `liblyrebird.so` / `libpsiphon.so` via `AETHER_NATIVE_LIB_DIR`), supporting **Full Device VPN** (`AetherVpnService` + `libhev-socks5-tunnel.so`) and **Proxy Only** mode (minSdk 29 / Android 10+).
- **Shared UI (`packages/ui/`)**: Design tokens, canonical v2.5.0 enums, telemetry/log parsers, collapsible advanced core settings panels, and update banners shared by both shells.

## Official Core Features Exposed

- **Protocols**: MASQUE (HTTP/3 & HTTP/2), WireGuard, Gool (NAT64), Gool Classic, MASQUE-in-MASQUE, Tor Only, and Psiphon Only.
- **Anti-DPI & Obfuscation**: Official `--noize` profiles (`off`, `light`, `firewall`, `balanced`, `gfw`, `aggressive`), UDP handshake openers (`auto`, `stun`, `quic-v2`, `off`), QUIC v2 toggle, HTTP/2 ClientHello fragmentation (`--fragment`, `--fragment-size`, `--fragment-delay`), and custom `--masque-sni`.
- **Carriers**: Tor & Psiphon in `off`, `chain` (inside tunnel), or `reverse` (carry tunnel) mode with bridge lines, relay filters, region selection, and CDN fronting options.
- **Routing & Chaining**: Forced per-protocol peer overrides, `--exit-loc`, `--exit-loc-secs`, `--handshake-via`, `--nat64`, block/direct `routes.txt` split routing with TLS/HTTP SNI sniffing, and `--upstream` proxy chaining.
- **Zero Trust & TLS**: Cloudflare Teams / Access tokens, Gateway mode, ECH configuration, custom BoringSSL cipher/extension controls, and `--register` identity pre-registration.

## Development & Verification

```powershell
# Verify or fetch the pinned official CluvexStudio/Aether binaries
node scripts/fetch-official-core.mjs --platform windows --dry-run
node scripts/fetch-official-core.mjs --platform windows
node scripts/fetch-official-core.mjs --platform android

# Desktop Rust shell
cd apps/desktop/src-tauri
cargo clippy --all-targets -- -D warnings
cargo test

# Desktop frontend
cd apps/desktop
npm ci
npx tsc --noEmit
npm test

# Android frontend & Kotlin unit tests
cd apps/android
npm ci
npx tsc -b
npm test
cd android
.\gradlew.bat :app:testDebugUnitTest

# Cross-layer architecture invariants
npm run verify-invariants
node scripts/verify-invariants.mjs --selftest-fail
```

## License

- GUI shell: AGPL-3.0-only.
- Bundled official engine & pluggable transports belong to **[CluvexStudio/Aether](https://github.com/CluvexStudio/Aether)** and ship with their upstream `LICENSES/` notices.
