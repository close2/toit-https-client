# `https-client`

Low-RAM HTTP/1.1 & HTTPS/1.1 + WSS client for ESP32 and host built directly on pure-Toit `tls13` (`toit-tls13`) without `pkg-http`, `lib/tls`, `net.x509`, or `toit-cert-roots`.

## Features

- **Minimal embedded flash & RAM footprint:** Pure-Toit HTTP/1.1 framing + TLS 1.3 (`secp256r1`, `secp384r1`, `secp521r1`, ECDSA & RSA-PSS) with `WEB-PKI-TRUST-ANCHORS` (~10 KB) or SPKI pinning.
- **Keep-alive + PSK session resumption:** Single-slot keep-alive connection pooling and automatic 4-host LRU `NewSessionTicket` resumption.
- **Tree-shaken `wss://` WebSocket client:** `client.web-socket` provides RFC 6455 messaging. Applications that never call it don't contain the WebSocket code: the test suite compiles a REST-only program with `--snapshot --strip -O2` and asserts that no WebSocket code (identified by its handshake GUID string) is left in the snapshot.
- **Safe defaults:** Strict HTTPS/WSS enforcement by default (`--allow-http=true` opts into plain `http://`/`ws://`), bounded response headers (`--max-header-size=8192`), bounded in-memory bodies (`read-all`/`read-string`/`json` default to 32 KB), HTTPS -> HTTP redirect downgrade protection, and credential stripping on cross-origin redirects (`Authorization`, `Proxy-Authorization`, `Cookie`, `Host` plus anything in `--sensitive-headers`).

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

## Notes

- **Synced clock (ESP32):** certificate validity periods are checked against the
  wall clock. Sync the clock (e.g. NTP) before the first HTTPS request, or pass
  `--allow-unsynced-clock` to skip validity checks while the clock is obviously unset.
- **Memory:** `Response.read-all`, `read-string` and `json` buffer at most
  `Response.DEFAULT-MAX-BODY-SIZE` (32 KB) unless `--max-size` is given. With a
  `Content-Length` the buffer is allocated once; `json` decodes from the stream.
  Use `resp.body` to stream larger bodies.
- **Timeouts:** `--read-timeout` bounds each read, `--write-timeout` each write
  (uploads are written in 16 KB slices), `--connect-timeout` the connect + TLS handshake.
- **Concurrency:** a `Client` handles one request at a time. Starting a request
  (from any task) aborts the connection of a previous response whose body has not
  been read to the end. Use one `Client` per task if requests must overlap.
- **Keep-alive and retries:** reading a body to the end returns the connection to
  the pool; a later `resp.close` is then a no-op. A request on a reused connection
  is retried once on a fresh connection if the connection fails before any response
  byte arrived and the body is replayable (`null` or `io.Data`), including `POST`.
  Idle connections older than the server's `Keep-Alive: timeout` (minus 1 s), or
  older than 4 s for non-idempotent requests when no timeout was announced, are not reused.
- **WebSocket closing:** `receive` returns `null` after the peer's close frame
  (`close-code`/`close-reason`), and throws `WEBSOCKET_ABNORMAL_CLOSURE` (code 1006)
  if the connection ends without one. `close` waits up to 1 s (`--timeout`) for the
  server's close frame.

## Testing

```sh
toit pkg install && (cd tests && toit pkg install)
toit tests/https-client-test.toit          # or: cd tests && toit https-client-test.toit
HTTPS_CLIENT_LIVE_TEST=1 toit tests/https-client-test.toit   # also hit the live endpoint
```
