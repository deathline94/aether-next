# Aether Next

<p align="center"><img src="packages/ui/brand/aether-mark-1024.png" width="120" alt="Aether Next icon"></p>

**A free, open-source tunnel client for restricted networks — MASQUE, WireGuard, Gool, Tor and Psiphon in one GUI for Windows and Android.**


Aether Next is a friendly graphical app built around the official [CluvexStudio/Aether](https://github.com/CluvexStudio/Aether) tunnel core. The core does the hard work of getting your traffic through heavily filtered networks; Aether Next gives you buttons, settings screens and live status instead of a command line. You don't need to rent a server, buy a subscription, or paste config files — install it, pick a protocol, connect.

![Aether Next on Windows](Docs/screenshots/desktop.png)

It is **not a fork** of the Aether core. Every release bundles the official upstream binaries, pinned to a tested version and verified against their SHA-256 checksums, so what runs on your device is exactly what CluvexStudio published.

## Download

Get the latest version from **[GitHub Releases](https://github.com/deathline94/aether-next/releases/latest)**:

- **Windows** — `AetherNext-windows-x64-setup.exe` (installer), or `AetherNext-portable-windows-x64.zip` if you prefer a portable build with no installation.
- **Android 10 or newer** — `AetherNext-android-arm64-v8a.apk` for almost every modern phone (use `armeabi-v7a` for older 32-bit devices, `x86_64` for emulators, or `universal` if you're not sure). You may need to allow installing from your browser/files app.

Every release also ships `SHA256SUMS.txt` so you can verify your download.

The app checks for GUI updates on startup and can download and install them inline. It also checks whether a newer official Aether core exists and shows a notice linking to the upstream release — core binaries are never swapped independently of a tested Aether Next release.

<p align="center"><img src="Docs/screenshots/android.png" width="320" alt="Aether Next on Android"></p>

## Features

- **Five ways through the filter** — MASQUE, WireGuard, Gool, Tor and Psiphon protocols in one app; if one is blocked on your network, switch to another.
- **Anti-DPI obfuscation** — built-in noise profiles (`light`, `firewall`, `balanced`, `gfw`, `aggressive`), handshake openers, ClientHello fragmentation and custom SNI, exposed as settings instead of command-line flags.
- **Tor and Psiphon carriers** — run Tor/Psiphon inside the tunnel, or carry the tunnel through them, with bridge lines, relay filters, region selection and CDN fronting options.
- **Routing control** — split routing with block/direct rules (`routes.txt`) and SNI sniffing, per-protocol peer overrides, exit-location selection, and upstream proxy chaining.
- **Zero Trust support** — Cloudflare Teams / Access tokens, Gateway mode and ECH configuration for people who need them.
- **Two modes per platform** — Windows: System Proxy or Proxy Only. Android: Full Device VPN (routes all apps) or Proxy Only.
- **Advanced settings, organised** — every core option lives in collapsible panels with live logs/telemetry, shared between the Windows and Android apps so both feel the same.

## Protocols

| Protocol | What it is |
|---|---|
| **MASQUE** | Tunnel over HTTP/3 (QUIC) or HTTP/2 — the same family of technology Cloudflare WARP uses, with an HTTP/2 fallback for networks that throttle UDP. |
| **WireGuard** | Fast, modern VPN protocol. |
| **Gool / Gool Classic** | WireGuard carried over MASQUE via NAT64 ("WARP-in-WARP" style chaining) for networks where plain WireGuard is fingerprinted. |
| **MASQUE-in-MASQUE** | A MASQUE tunnel nested inside another MASQUE tunnel. |
| **Tor Only** | Route through the Tor network, with bridge support. |
| **Psiphon Only** | Route through the Psiphon circumvention network, with region selection. |

Tor and Psiphon can also act as carriers for the other protocols (inside the tunnel, or carrying it) instead of being used on their own.

## How is this different from upstream Aether?

[CluvexStudio/Aether](https://github.com/CluvexStudio/Aether) is the tunnel engine — a command-line core. Aether Next is a GUI shell around the official, unmodified core:

- **Same engine, no fork.** Pinned official binaries (`aether`, `lyrebird`, `psiphon-tunnel-core`), SHA-256-verified at packaging time, shipped with upstream licence notices.
- **Graphical everything.** Protocol/anti-DPI/carrier/routing options as settings screens, live connection status and logs, update banners — on Windows (Tauri) and Android (Kotlin).
- **Tested combinations.** The GUI and the core version it bundles are released and verified together; the core is never auto-updated on its own.

If you prefer the command line, use upstream Aether directly — it's excellent. If you want to click instead of type, that's what this is for.

## FAQ

**Is it a VPN?**
It's a tunnel/circumvention client. On Android, Full Device VPN mode routes all your apps' traffic through the tunnel, like a VPN. On Windows it works as a system proxy (or proxy-only for apps you point at it). Either way, the goal is reaching the open internet from a restricted network.

**Do I need a server or an account?**
No server to rent and no subscription to buy. Install, choose a protocol, connect. (Advanced users can optionally add Cloudflare Zero Trust / Access tokens or pre-register an identity — that's optional, not required.)

**Is it free?**
Yes — free and open source. The GUI is licensed AGPL-3.0; the bundled core and transports keep their upstream licences.

**Which protocol should I try first?**
Start with MASQUE. If your network blocks or throttles it, try Gool, then Psiphon or Tor modes, and experiment with the anti-DPI noise profiles — different networks filter differently, which is exactly why the app ships several options.

**Is my traffic logged / who runs the servers?**
Aether Next is just the client on your device; it doesn't run a service of its own. Your traffic exits through whichever network the protocol you picked uses (for example Cloudflare's network for MASQUE/WireGuard-style modes, the Tor network, or Psiphon's network) — each with its own policies, same as using the upstream core directly.

**Why does Android ask for VPN permission?**
Full Device VPN mode uses Android's VPN API (`VpnService`) to route all apps through the tunnel. If you only want specific apps proxied, use Proxy Only mode instead.

## Building from source

The GUI is a Windows Tauri v2 + React shell (`apps/desktop/`), an Android Kotlin + WebView + React shell (`apps/android/`, minSdk 29), and a shared UI package (`packages/ui/`). Core binaries are fetched from pinned official CluvexStudio/Aether releases and verified against `SHA256SUMS.txt` (`packaging/core-version.json`).

```powershell
# Fetch/verify the pinned official core binaries
node scripts/fetch-official-core.mjs --platform windows --dry-run
node scripts/fetch-official-core.mjs --platform windows
node scripts/fetch-official-core.mjs --platform android

# Desktop
cd apps/desktop
npm ci
npx tsc --noEmit
npm test
cd src-tauri
cargo clippy --all-targets -- -D warnings
cargo test

# Android
cd apps/android
npm ci
npx tsc -b
npm test
cd android
.\gradlew.bat :app:testDebugUnitTest

# Cross-layer architecture invariants
npm run verify-invariants
```

## License & credits

- GUI shell: **AGPL-3.0-only**.
- The tunnel engine and pluggable transports are the work of **[CluvexStudio/Aether](https://github.com/CluvexStudio/Aether)** and ship with their upstream `LICENSES/` notices. Aether Next exists because they built the core — go star their repo too.
