// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import expect show *
import host.directory
import host.file
import host.pipe
import http
import https-client show *
import https-server
import io
import net
import tls13

class ChunkStream_ extends io.Reader:
  chunks_/List
  idx_/int := 0

  constructor .chunks_:

  read_ -> ByteArray?:
    if idx_ >= chunks_.size: return null
    return chunks_[idx_++] as ByteArray

generate-certs tmp/string -> List:
  ca-key := "$tmp/ca.key"
  ca-cert := "$tmp/ca.pem"
  srv-key := "$tmp/srv.key"
  srv-csr := "$tmp/srv.csr"
  srv-cert := "$tmp/srv.pem"
  srv-ext := "$tmp/srv.ext"

  pipe.backticks ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", ca-key]
  pipe.backticks [
    "openssl", "req", "-x509", "-new", "-key", ca-key, "-sha384",
    "-days", "7", "-subj", "/CN=Test CA",
    "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    "-out", ca-cert,
  ]
  pipe.backticks ["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", srv-key]
  pipe.backticks ["openssl", "req", "-new", "-key", srv-key, "-subj", "/CN=localhost", "-out", srv-csr]
  file.write-contents "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n" --path=srv-ext
  pipe.backticks [
    "openssl", "x509", "-req", "-in", srv-csr, "-CA", ca-cert, "-CAkey", ca-key,
    "-CAcreateserial", "-out", srv-cert, "-days", "5", "-sha384", "-extfile", srv-ext,
  ]
  return [
    (file.read-contents ca-cert).to-string,
    (file.read-contents srv-cert).to-string,
    file.read-contents srv-key,
  ]

main:
  tmp := directory.mkdtemp "/tmp/https-client-test-"
  network := net.open
  server/https-server.Server? := null
  plain-tcp/any := null
  plain-http/http.Server? := null
  try:
    certs := generate-certs tmp
    anchors := tls13.TrustAnchor.list-from-pem (certs[0] as string)
    chain := tls13.CertificateChain.from-pem
        --pem-chain=(certs[1] as string)
        --private-key=(certs[2] as ByteArray)

    // Plain HTTP server (used for --allow-http test and HTTPS -> HTTP downgrade rejection test).
    plain-tcp = network.tcp-listen 0
    plain-port := plain-tcp.local-address.port
    plain-http = http.Server --max-tasks=2
    task::
      plain-http.listen plain-tcp:: | req/http.RequestIncoming writer/http.ResponseWriter |
        auth := req.headers.single "Authorization"
        writer.headers.set "Content-Type" "text/plain"
        writer.out.write "plain-ok auth=$(auth or "none")"
        writer.close

    // Track resumed sessions on server.
    resumed-count := 0
    tcp-sock := network.tcp-listen 0
    port := tcp-sock.local-address.port
    server = https-server.Server --certificate=chain --max-tasks=4
    task::
      server.listen tcp-sock:: | req/http.RequestIncoming writer/http.ResponseWriter |
        info := server.connection-info
        if info and info.session-resumed: resumed-count++
        path := req.query.resource
        if path == "/json":
          writer.headers.set "Content-Type" "application/json"
          writer.out.write "{\"ok\":true,\"method\":\"$req.method\",\"peer\":\"$info.peer-address\"}"
        else if path == "/echo":
          writer.headers.set "Content-Type" "application/octet-stream"
          while c := req.body.read:
            writer.out.write c
        else if path == "/chunked":
          writer.headers.set "Content-Type" "text/plain"
          writer.out.write "part1-"
          sleep --ms=5
          writer.out.write "part2-"
          sleep --ms=5
          writer.out.write "part3"
        else if path == "/close-me":
          writer.headers.set "Connection" "close"
          writer.headers.set "Content-Type" "text/plain"
          writer.out.write "closing-resumed=$(info.session-resumed)"
        else if path == "/redir-302":
          writer.headers.set "Location" "/json"
          writer.write-headers 302
        else if path == "/redir-303":
          while req.body.read: null
          writer.headers.set "Location" "/json"
          writer.write-headers 303
        else if path == "/redir-downgrade":
          writer.headers.set "Location" "http://127.0.0.1:$plain-port/down"
          writer.write-headers 302
        else if path == "/ws":
          ws := server.web-socket req writer
          if ws:
            try:
              while msg := ws.receive:
                if msg is string:
                  ws.send "echo:$(msg as string)"
                else:
                  ws.send msg
            finally:
              ws.close
            continue.listen
        else if path == "/big-hdr":
          writer.headers.set "X-Big" ("B" * 9000)
          writer.out.write "big"
        else:
          auth := req.headers.single "Authorization"
          writer.headers.set "Content-Type" "text/plain"
          writer.out.write "$req.method $path auth=$(auth or "none")"
        writer.close

    client := Client network --trust-roots=anchors
    try:
      // 1. GET JSON & response helpers + keep-alive reuse.
      r1 := client.get --uri="https://localhost:$port/json"
      expect-equals 200 r1.status-code
      j := r1.json as Map
      expect-equals true j["ok"]
      expect-equals "GET" j["method"]

      // 2. POST 32 KB binary over reused keep-alive connection (server resumed-count remains 0).
      payload := ByteArray 32_768: (it * 19 + 5) & 0xff
      r2 := client.post payload --uri="https://localhost:$port/echo" --content-type="application/octet-stream"
      expect-equals 200 r2.status-code
      expect-equals payload r2.read-all
      expect-equals 0 resumed-count

      // 3. Streaming io.Reader chunked upload + chunked response.
      stream := ChunkStream_ [
        "hello-".to-byte-array,
        "chunked-".to-byte-array,
        "world".to-byte-array,
      ]
      r3 := client.post stream --uri="https://localhost:$port/echo"
      expect-equals "hello-chunked-world" r3.read-string

      r-chunked := client.get --uri="https://localhost:$port/chunked"
      expect-equals "part1-part2-part3" r-chunked.read-string

      // 4. PUT and DELETE JSON/text methods.
      r-put := client.put-json {"k": 42} --uri="https://localhost:$port/echo"
      expect-equals "{\"k\":42}" r-put.read-string
      r-del := client.delete --uri="https://localhost:$port/resource"
      expect-equals "DELETE /resource auth=none" r-del.read-string

      // 5. Connection: close forces TCP reconnect -> client automatically uses cached PSK ticket!
      r-close := client.get --uri="https://localhost:$port/close-me"
      expect-equals "closing-resumed=false" r-close.read-string
      // Small yield so ticket arrives cleanly if sent right at end, then next request resumes!
      r-resumed := client.get --uri="https://localhost:$port/close-me"
      expect-equals "closing-resumed=true" r-resumed.read-string
      expect resumed-count >= 1

      // 6. Redirects (302, 303 POST->GET) and HTTPS->HTTP downgrade block.
      r-302 := client.get --uri="https://localhost:$port/redir-302"
      expect-equals "GET" ((r-302.json as Map)["method"])
      r-303 := client.post "ignored" --uri="https://localhost:$port/redir-303"
      expect-equals "GET" ((r-303.json as Map)["method"])

      downgrade-err := catch: client.get --uri="https://localhost:$port/redir-downgrade"
      expect-not-null downgrade-err
      expect (downgrade-err.stringify.contains "INSECURE_REDIRECT")

      // 7. Plain http:// blocked unless --allow-http=true.
      http-err := catch: client.get --uri="http://127.0.0.1:$plain-port/test"
      expect-not-null http-err
      expect (http-err.stringify.contains "INSECURE_SCHEME")

      plain-client := Client network --allow-http=true --trust-roots=anchors
      try:
        rp := plain-client.get --uri="http://127.0.0.1:$plain-port/test"
        expect-equals "plain-ok auth=none" rp.read-string
      finally:
        plain-client.close

      // 8. Bounded header size & bounded response read-all size.
      hdr-err := catch: client.get --uri="https://localhost:$port/big-hdr"
      expect-not-null hdr-err
      expect (hdr-err.stringify.contains "HEADER_TOO_LARGE")

      r-size := client.get --uri="https://localhost:$port/chunked"
      size-err := catch: r-size.read-all --max-size=5
      expect-not-null size-err
      expect (size-err.stringify.contains "RESPONSE_TOO_LARGE")

      // 9. wss:// WebSocket client <-> https-server WebSocket (text, 8 KB binary, ping, close).
      ws := client.web-socket --uri="wss://localhost:$port/ws"
      try:
        ws.send-text "hello-wss"
        expect-equals "echo:hello-wss" ws.receive
        ws.ping "p".to-byte-array
        bin := ByteArray 8192: (it * 13 + 1) & 0xff
        ws.send-bytes bin
        expect-equals bin ws.receive
        ws.close
      finally:
        ws.close
    finally:
      client.close

    // 10. Verify zero legacy TLS dependencies in lockfile & WebSocket -O2 tree-shaking.
    lock-txt := (file.read-contents "../package.lock").to-string
    expect-not (lock-txt.contains "pkg-http")
    expect-not (lock-txt.contains "certificate-roots")
    verify-websocket-tree-shaking tmp

    // 11. Live Cloudflare Tunnel end-to-end check against iot-cert.hexe.monster.
    test-live-cloudflare network

    print "https-client-test: ALL PASSED"
  finally:
    if server: catch: server.close
    if plain-http: catch: plain-http.close
    if plain-tcp: catch: plain-tcp.close
    network.close
    catch: directory.rmdir tmp --recursive

verify-websocket-tree-shaking tmp/string -> none:
  local-tmp := directory.mkdtemp ".tmp-shake-"
  try:
    rest-src := "$local-tmp/rest-only.toit"
    ws-src := "$local-tmp/with-ws.toit"
    rest-snap := "$tmp/rest.snapshot"
    ws-snap := "$tmp/ws.snapshot"

    file.write-contents """
import https-client show Client
import net
main args/List:
  if args.size > 999:
    c := Client net.open
    print (c.get --uri="https://example.com").read-string
    c.close
""" --path=rest-src

    file.write-contents """
import https-client show Client
import net
main args/List:
  if args.size > 999:
    c := Client net.open
    print (c.get --uri="https://example.com").read-string
    ws := c.web-socket --uri="wss://example.com/ws"
    ws.send-text "hi"
    print ws.receive
    ws.close
    c.close
""" --path=ws-src

    pipe.backticks ["toit", "compile", "--snapshot", "--strip", "-O2", "-o", rest-snap, rest-src]
    pipe.backticks ["toit", "compile", "--snapshot", "--strip", "-O2", "-o", ws-snap, ws-src]
    rest-size := file.size rest-snap
    ws-size := file.size ws-snap
    expect ws-size > rest-size
    print "tree-shake snapshot sizes: rest_only=$rest-size B, with_websocket=$ws-size B (delta=$(ws-size - rest-size) B)"
  finally:
    catch: directory.rmdir local-tmp --recursive

test-live-cloudflare network/net.Client -> none:
  client := Client network
  try:
    resp := null
    err := catch:
      resp = client.get --uri="https://iot-cert.hexe.monster/"
    if err or not resp:
      print "skipping live Cloudflare HTTPS test: $err"
      return
    expect (resp.status-code >= 200 and resp.status-code < 500)
    resp.drain
  finally:
    client.close
