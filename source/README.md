# Obatro

A DPI circumvention tool for Windows and Android. It can also work as a tunnel through your own server.

The interface is available in English and Turkish. You pick a language on first launch and can change it later under Advanced.

## Installation

On GitHub, go to Actions > build > Run workflow. It produces two packages: `obatro` (Windows and Linux server) and `obatro-apk`.

To build it yourself you need Go 1.26 or newer:

    go mod tidy && go test ./...

## Windows

`Obatro.exe` opens its panel at http://127.0.0.1:8880. Just press **Connect**.
To quit, use **Advanced > Close Obatro**. If the computer shuts down unexpectedly,
turn the proxy off manually under Settings > Network > Proxy.

**Cover all apps** also catches apps that ignore the proxy. Start it with
`yonetici-olarak-baslat.bat` (run as administrator). `WinDivert.dll` and `WinDivert64.sys` must be in the same folder.

- TCP 80/443 goes through Obatro, and DNS queries are answered over DoH.
- Existing connections are not touched, so restart the app you want to cover.
- Your IP address does not change and traffic is not encrypted. Do not use it together with another VPN.

**Advanced > Packet engine** (administrator) adds fake ClientHello, fake SYN and fake RST filtering.
If sites do not open, try a TTL between 3 and 8. Antivirus software and some game anti-cheat systems may block WinDivert.

Extra settings:

- Real TCP split: the ClientHello is sent in two segments. It stops splitting on its own if that causes trouble.
- TTL ladder: fake packets are sent with TTL, TTL-1 and TTL-2.
- QUIC IP fragment count: 2-6 (default 2).

## Android

Install the APK (Android 10+, arm64), press **Connect** and allow the VPN permission. The packet engine is not available on Android.
Each build is signed with a different key, so uninstall the old version before updating.

## How it works

- Methods include TLS record splitting, TCP splitting, disorder and OOB. If a reply takes more than 700 ms, the next
  method starts in parallel (up to 4). The one that works is remembered per site automatically.
- QUIC is blocked by default so the browser falls back to TCP. Optionally the Initial packet is split, with fake packets
  and (Windows, IPv4) IP fragmentation on top. Some networks drop IP fragments.
- With **Game Shield** on, the packet engine and UDP tunnel only touch Discord voice ports
  (19294-19344, 50000-50100). Turn it off if Roblox does not open.
- No method is applied to sites on the "Excluded sites" list.

## Your own server

Copy `obatro-server-linux`, `obatro.service` and `sunucu-kur.sh` into the same folder on your VPS and run:

    sudo sh sunucu-kur.sh

The script prints an `obatro://` connection code. Paste it into the **Server** tab. TCP and UDP 443 must be open.

- The tunnel uses HTTP/3 and falls back to TLS/TCP if UDP is blocked.
- The ECH key is included in the code, so the network only sees the outer name (`-ech-name`, default `www.microsoft.com`).
  Your server IP does not belong to that name, and a censor that compares the two may notice.
- A site that no method can open goes through the tunnel for 30 minutes.

## WireGuard

Without your own server, you can paste a provider's `.conf` file into **Server > Use a ready-made VPN**.
On Windows, game and voice UDP does not go this way. The file contains your private key, so do not share it.

## Limitations

- IP blocks can only be bypassed with a server or WireGuard.
- ECH is not added to your browser's own connections.

## License

This project is distributed under the GNU General Public License v3.0 only (GPL-3.0-only). See `LICENSE` for the full license text.
