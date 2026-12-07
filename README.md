# `https-client`

Low-RAM HTTP/1.1 & HTTPS/1.1 + WSS client for ESP32 and host built directly on pure-Toit `tls13` (`toit-tls13`) without `pkg-http`, `lib/tls`, `net.x509`, or `toit-cert-roots`.

## Features

- **Minimal embedded flash & RAM footprint:** Pure-Toit HTTP/1.1 framing + TLS 1.3 (`secp256r1`, `secp384r1`, `secp521r1`, ECDSA & RSA-PSS) with `WEB-PKI-TRUST-ANCHORS` (~10 KB) or SPKI pinning.
- **Keep-alive + PSK session resumption:** Single-slot keep-alive connection pooling and automatic 4-host LRU `NewSessionTicket` resumption.
- **Tree-shaken `wss://` WebSocket client:** `client.web-socket` provides RFC 6455 messaging while adding `0` bytes to `--snapshot --strip -O2` builds that only perform REST calls.
- **Safe defaults:** Strict HTTPS/WSS enforcement by default (`--allow-http=true` opts into plain `http://`/`ws://`), bounded response headers (`--max-header-size=8192`), and HTTPS -> HTTP redirect downgrade protection.

## Usage

```toit
import https-client
import net

main:
  network := net.open
  client := https-client.Client network
  try:
    resp := client.get --uri="https://iot-cert.hexe.monster/"
    print resp.read-string
  finally:
    client.close
    network.close
```
