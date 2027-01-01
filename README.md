# ObatroDPI

### A modular DPI troubleshooting toolkit for Windows and Android

Obatro is an open-source, Go-based networking project for diagnosing and addressing connectivity problems associated with Deep Packet Inspection (DPI). It brings together local traffic routing, DNS-over-HTTPS, configurable TCP/TLS and QUIC handling, platform-specific integrations, and optional user-configured tunnels in one project.

Obatro is designed to be approachable without hiding its complexity: start from the Windows control panel or Android app, then explore the source, per-domain routing, packet-engine options, or optional tunnel transports as needed. It is more than a single-purpose proxy, and its components are organized so contributors can inspect and build on them.

> **Privacy and responsible use:** Obatro is not an anonymity tool. Without a separately configured tunnel, it does not encrypt all traffic or change your public IP address. Follow applicable laws and network policies. Only use packet-level features on systems and networks you are authorized to use.

## Highlights

- **Windows and Android clients:** A local web control panel on Windows and an Android VPN-service integration for Android 10+ arm64.
- **Per-domain routing:** Choose which domains go direct and which use a configured tunnel.
- **DNS-over-HTTPS:** Resolve DNS through the project's DoH resolver.
- **Adaptive TCP/TLS handling:** Configurable record and TCP segmentation, reordering, and related strategies; successful strategies can be remembered per host.
- **QUIC and HTTP/3 support:** Configurable QUIC handling and HTTP/3 for the optional tunnel, with TLS/TCP transport fallback where configured.
- **Optional tunnel choices:** Connect to your own server or provide a WireGuard configuration.
- **Inspectable project:** Go source, Android app, tests, build workflow, and server setup scripts are available in the repository.

## Architecture

The diagram shows the major paths through the project. The exact route depends on the platform and the options you enable.

```mermaid
flowchart TD
    User[User] --> Client{Client}
    Client -->|Windows control panel| App[Obatro app and configuration]
    Client -->|Android app and VPN permission| App
    App --> Route{Routing and domain rules}
    Route -->|Direct domains| Direct[System network]
    Route -->|Local proxy path| Proxy[Local proxy]
    Route -->|Windows advanced mode| Engine[WinDivert packet engine]
    Route -->|Android VPN mode| AndroidVPN[Android VPN service]
    Proxy --> DNS[DNS-over-HTTPS]
    Proxy --> Strategies[TCP and TLS strategies]
    Proxy --> QUIC[QUIC handling]
    Proxy --> Tunnel{Optional tunnel}
    AndroidVPN --> Tunnel
    Tunnel -->|HTTP/3 over QUIC| Server[User-configured server]
    Tunnel -->|TLS over TCP fallback| Server
    Tunnel -->|WireGuard configuration| WG[WireGuard peer]
    Strategies --> Network[Destination network]
    QUIC --> Network
    Engine --> Network
    Server --> Network
    WG --> Network
```

## Quick start

### Downloads — latest release

Get ready-to-use files from [ObatroDPI v1.0.0.1 Releases](https://github.com/k0xnop2/ObatroDPI/releases/tag/v1.0.0.1):

- [Windows app (GUI)](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/Obatro.exe)
- [Windows console build](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/obatro-console.exe)
- [Android APK (Android 10+, arm64)](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/obatro.apk)
- [Linux server (x86_64)](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/obatro-server-linux)
- [Windows launcher script](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/yonetici-olarak-baslat.bat)
- [Linux server installer](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/sunucu-kur.sh) and [systemd service](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/obatro.service)
- [Source code with GPL license](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/ObatroDPI-v1.0.0.1-source.zip)

### Windows

1. Download [Obatro.exe](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/Obatro.exe).
2. Run it and open `http://127.0.0.1:8880`.
3. Select **Bağlan** (Connect). The advanced packet engine requires administrator privileges and matching WinDivert files; the basic local proxy does not.

If Obatro exits unexpectedly, check Windows **Settings → Network & internet → Proxy** and turn off the proxy if it remains enabled.

### Android

Download the [Android APK](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/obatro.apk) for Android 10+ arm64, install it, tap **Bağlan** (Connect), and grant Android's VPN permission. The Windows packet engine is not part of the Android client.

### Build and test the Go source

Install Go 1.26 or later, then build or test from the repository root:

```sh
cd source
go build .
go mod tidy
go test ./...
```

The build workflow documents additional platform-specific build and packaging steps.

## Regional quick-start guides

- [Türkçe — hızlı başlangıç](./README.tr.md)
- [Русский — краткое руководство](./README.ru.md)
- [فارسی — راهنمای شروع سریع](./README.fa.md)

## Explore the source

The source archive has also been unpacked into [`source/`](./source/) so files can be browsed directly on GitHub.

| Area | Entry points |
| --- | --- |
| App and UI | [`main.go`](./source/main.go), [`ui.html`](./source/ui.html) |
| Proxy and DNS | [`proxy.go`](./source/proxy.go), [`doh.go`](./source/doh.go) |
| Packet and protocol handling | [`packet.go`](./source/packet.go), [`desync.go`](./source/desync.go), [`quic.go`](./source/quic.go), [`h3.go`](./source/h3.go) |
| Tunnel and VPN | [`tunnel.go`](./source/tunnel.go), [`vpn.go`](./source/vpn.go), [`wg.go`](./source/wg.go) |
| Platform integrations | [`divert_windows.go`](./source/divert_windows.go), [`android/`](./source/android/) |
| Tests and setup | [`*_test.go`](./source/), [`scripts/`](./source/scripts/) |

Download the [latest source archive](https://github.com/k0xnop2/ObatroDPI/releases/download/v1.0.0.1/ObatroDPI-v1.0.0.1-source.zip).

## Screenshots

No verified screenshots are currently included in the repository. The architecture diagram above is based on the checked-in source; screenshots can be added here when captured from a real build.

## Limitations

- Without a configured server or WireGuard tunnel, Obatro does not encrypt all network traffic or hide your IP address.
- Some applications do not use the system proxy. Existing connections may need to be restarted after changing settings.
- The Windows packet engine depends on WinDivert and may be blocked by antivirus software or other system protections.
- Android uses its VPN-service integration and does not include the Windows packet engine.
- Network behavior varies by device, operating system, and network configuration; no bypass or connectivity outcome is guaranteed.

## License

Obatro is distributed under the [GNU General Public License v3.0 only](./LICENSE) (`GPL-3.0-only`). See the license for terms governing use, modification, and redistribution.
