// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.sha1 show sha1
import encoding.base64
import expect show *
import host.directory
import host.file
import host.pipe
import http
import https-client show *
import https-client.uri show ParsedUri
import https-server
import io
import monitor
import net
import net.tcp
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
        pauth := req.headers.single "Proxy-Authorization"
        cookie := req.headers.single "Cookie"
        writer.headers.set "Content-Type" "text/plain"
        writer.out.write "plain-ok auth=$(auth or "none") pauth=$(pauth or "none") cookie=$(cookie or "none")"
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
        else if path == "/redir-huge":
          writer.headers.set "Location" "/json"
          writer.headers.set "Content-Type" "text/plain"
          writer.write-headers 302
          writer.out.write ("X" * 16_384)
        else if path == "/redir-query-scheme":
          writer.headers.set "Location" "/json?next=https://other.example.com/cb"
          writer.write-headers 302
        else if path == "/alpn":
          writer.headers.set "Content-Type" "text/plain"
          writer.out.write (info.alpn-protocol or "none")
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
        expect-equals "plain-ok auth=none pauth=none cookie=none" rp.read-string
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

    // 10. Security audit regression tests (HTTP-01..HTTP-07).
    test-security-regressions network anchors chain port plain-port

    // 11. Verify zero legacy TLS dependencies in lockfile & WebSocket -O2 tree-shaking.
    lock-txt := (file.read-contents "../package.lock").to-string
    expect-not (lock-txt.contains "pkg-http")
    expect-not (lock-txt.contains "certificate-roots")
    verify-websocket-tree-shaking tmp

    // 12. Live Cloudflare Tunnel end-to-end check against iot-cert.hexe.monster.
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

test-security-regressions
    network/net.Client
    anchors/List
    chain/tls13.CertificateChain
    port/int
    plain-port/int -> none:
  // HTTP-01: Header, method, URI, and bare-CR injection checks.
  h := Headers
  ["Bad Name", "", "X:Y", "X\r\nY"].do: | bad-name |
    expect-error-contains "INVALID_HEADER_NAME": h.set bad-name "ok"
    expect-error-contains "INVALID_HEADER_NAME": h.add bad-name "ok"
  ["ok\r\nX-Evil: 1", "ok\r", "ok\n", "ok\x00", "ok\x7f"].do: | bad-val |
    expect-error-contains "INVALID_HEADER_VALUE": h.set "X-Test" bad-val
    expect-error-contains "INVALID_HEADER_VALUE": h.add "X-Test" bad-val

  ["https://localhost/a b", "https://localhost/a\r\nb", "https://bad host/a"].do: | bad-uri |
    expect-error-contains "INVALID_URI": ParsedUri.parse bad-uri
  base-uri := ParsedUri.parse "https://localhost/base"
  ["/a\rb", "/a b", "/a\nb"].do: | bad-loc |
    expect-error-contains "INVALID_URI": base-uri.resolve bad-loc

  c-http1 := Client network --trust-roots=anchors
  try:
    expect-error-contains "INVALID_HTTP_METHOD":
      c-http1.request "GET /evil" null --uri="https://localhost:$port/json"
    expect-error-contains "INVALID_HEADER_VALUE":
      c-http1.post "x" --uri="https://localhost:$port/echo" --content-type="text/plain\r\nEvil: 1"
  finally:
    c-http1.close

  // HTTP-01 + HTTP-03 + HTTP-05: Scripted raw HTTP/1.1 server tests.
  raw-http-listener := network.tcp-listen 0
  raw-http-port := raw-http-listener.local-address.port
  scripted-responses := Deque
  raw-http-task := task::
    catch:
      while true:
        sock := raw-http-listener.accept
        if not sock: continue
        task::
          try:
            catch:
              sock.in.read
              spec := scripted-responses.remove-first
              if spec is string:
                sock.out.write (spec as string)
              else:
                // Stalled body spec: [head/string, delay-ms/int, tail/string].
                parts := spec as List
                sock.out.write (parts[0] as string)
                sleep --ms=(parts[1] as int)
                catch: sock.out.write (parts[2] as string)
          finally:
            catch: sock.close

  plain-c := Client network --allow-http=true
  try:
    // HTTP-01: Bare CR in server header line rejected.
    scripted-responses.add "HTTP/1.1 200 OK\r\nX-Bad: foo\rbar\r\nContent-Length: 2\r\n\r\nok"
    expect-error-contains "PROTOCOL_ERROR":
      plain-c.get --uri="http://127.0.0.1:$raw-http-port/bare-cr"

    // HTTP-03: Conflicting CL, TE+CL, signed CL, whitespace-trimmed header names rejected; identical CL accepted.
    [
      "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Length: 2\r\n\r\nok",
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
      "HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nok",
      "HTTP/1.1 200 OK\r\n Content-Length: 2\r\n\r\nok",
      "HTTP/1.1 200 OK\r\nContent-Length : 2\r\n\r\nok",
    ].do: | bad-resp |
      scripted-responses.add bad-resp
      expect-error-contains "PROTOCOL_ERROR":
        plain-c.get --uri="http://127.0.0.1:$raw-http-port/bad-framing"

    scripted-responses.add "HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\n\r\nok"
    r-dup-cl := plain-c.get --uri="http://127.0.0.1:$raw-http-port/dup-cl"
    expect-equals "ok" r-dup-cl.read-string

    // HTTP-05: Stalled body read times out within read-timeout.
    scripted-responses.add ["HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nabc", 800, "def"]
    timed-c := Client network --allow-http=true --read-timeout=(Duration --ms=150)
    try:
      r-stall := timed-c.get --uri="http://127.0.0.1:$raw-http-port/stall"
      err-stall := catch: r-stall.read-all
      expect-equals DEADLINE-EXCEEDED-ERROR err-stall
    finally:
      timed-c.close
  finally:
    plain-c.close
    raw-http-task.cancel
    catch: raw-http-listener.close

  // HTTP-02: HTTPS EOF-delimited body requires TLS close_notify.
  eof-raw-listener := network.tcp-listen 0
  eof-port := eof-raw-listener.local-address.port
  eof-tls-srv := tls13.ServerSocket eof-raw-listener (tls13.ServerConfig --certificate=chain --alpn-protocols=["http/1.1"] --enable-resumption=false)
  eof-hold-latch := monitor.Latch
  eof-hold := false
  eof-srv-task := task::
    while ss := eof-tls-srv.accept:
      task::
        try:
          ss.in.read
          if eof-hold:
            ss.out.write "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ntrunc-eof"
            eof-hold-latch.get
          else:
            ss.out.write "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nclean-eof"
          ss.close
        finally:
          catch: ss.close

  c-eof := Client network --trust-roots=anchors --enable-resumption=false
  try:
    r-clean := c-eof.get --uri="https://localhost:$eof-port/eof"
    expect-equals "clean-eof" r-clean.read-string

    // Proxy that drops connection right after forwarding the first encrypted server record after HTTP request.
    eof-hold = true
    trunc-proxy-listener := network.tcp-listen 0
    trunc-proxy-port := trunc-proxy-listener.local-address.port
    trunc-proxy-task := task::
      c-sock/tcp.Socket? := null
      while not c-sock:
        c-sock = trunc-proxy-listener.accept
      s-sock := network.tcp-connect "127.0.0.1" eof-port
      req-sent := monitor.Latch
      t-c2s := task::
        try:
          catch:
            enc-count := 0
            while chunk := c-sock.in.read:
              // Count records of type 23 (Client Finished = 1, HTTP request = 2).
              pos := 0
              while pos + 5 <= chunk.size:
                rtype := chunk[pos]
                rlen := (chunk[pos + 3] << 8) | chunk[pos + 4]
                if rtype == 23:
                  enc-count++
                  if enc-count >= 2 and not req-sent.has-value:
                    req-sent.set true
                pos += 5 + rlen
              s-sock.out.write chunk
        finally:
          catch: s-sock.close
      try:
        catch:
          while chunk := s-sock.in.read:
            c-sock.out.write chunk
            if req-sent.has-value:
              break
      finally:
        catch: c-sock.close
        catch: s-sock.close
        t-c2s.cancel

    try:
      r-trunc := c-eof.get --uri="https://localhost:$trunc-proxy-port/eof"
      expect-error-contains "UNEXPECTED_EOF": r-trunc.read-string
    finally:
      eof-hold-latch.set true
      trunc-proxy-task.cancel
      catch: trunc-proxy-listener.close
  finally:
    c-eof.close
    eof-tls-srv.close
    eof-srv-task.cancel

  // HTTP-04: WebSocket 64-bit negative length, invalid CLOSE frames, and invalid UTF-8.
  ws-raw-listener := network.tcp-listen 0
  ws-raw-port := ws-raw-listener.local-address.port
  ws-frames := Deque
  ws-srv-task := task::
    catch:
      while true:
        sock := ws-raw-listener.accept
        if not sock: continue
        task::
          try:
            catch:
              req-txt := ""
              while chunk := sock.in.read:
                req-txt += chunk.to-string-non-throwing
                if req-txt.contains "\r\n\r\n": break
              key-line-idx := req-txt.index-of "Sec-WebSocket-Key: "
              expect key-line-idx >= 0
              key-start := key-line-idx + "Sec-WebSocket-Key: ".size
              key-end := req-txt.index-of "\r\n" key-start
              ws-key := req-txt[key-start..key-end]
              accept := base64.encode (sha1 "$(ws-key)258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
              sock.out.write "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n"
              sock.out.write (ws-frames.remove-first as ByteArray)
              sleep --ms=50
            finally:
              catch: sock.close

  ws-client := Client network --allow-http=true
  try:
    [
      [#[0x89, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], "WEBSOCKET_PROTOCOL_ERROR"],
      [#[0x88, 0x01, 0x00], "WEBSOCKET_PROTOCOL_ERROR"],
      [#[0x88, 0x02, 0x03, 0xed], "WEBSOCKET_PROTOCOL_ERROR"],
      [#[0x81, 0x02, 0xff, 0xfe], "WEBSOCKET_INVALID_UTF8"],
    ].do: | spec/List |
      ws-frames.add (spec[0] as ByteArray)
      ws := ws-client.web-socket --uri="ws://127.0.0.1:$ws-raw-port/ws"
      try:
        expect-error-contains (spec[1] as string): ws.receive
      finally:
        ws.close
  finally:
    ws-client.close
    ws-srv-task.cancel
    catch: ws-raw-listener.close

  // HTTP-05 + HTTP-06: Bounded redirect drain, HTTPS->HTTP downgrade block even with --allow-http=true,
  // explicit --allow-insecure-redirects=true + credential stripping, relative Location with ://, host case normalization.
  c-allow-http := Client network --allow-http=true --trust-roots=anchors
  try:
    r-huge := c-allow-http.get --uri="https://localhost:$port/redir-huge"
    expect-equals 200 r-huge.status-code
    expect-equals "GET" ((r-huge.json as Map)["method"])

    expect-error-contains "INSECURE_REDIRECT":
      c-allow-http.get --uri="https://localhost:$port/redir-downgrade"

    r-qscheme := c-allow-http.get --uri="https://localhost:$port/redir-query-scheme"
    expect-equals 200 r-qscheme.status-code
    expect-equals true ((r-qscheme.json as Map)["ok"])

    r-upper := c-allow-http.get --uri="HTTPS://LOCALHOST:$port/json"
    expect-equals 200 r-upper.status-code
    r-upper.drain
  finally:
    c-allow-http.close

  c-allow-down := Client network --allow-http=true --allow-insecure-redirects=true --trust-roots=anchors
  try:
    cred-hdrs := Headers
    cred-hdrs.set "Authorization" "Bearer secret"
    cred-hdrs.set "Proxy-Authorization" "Basic abc"
    cred-hdrs.set "Cookie" "sid=xyz"
    r-down := c-allow-down.get --uri="https://localhost:$port/redir-downgrade" --headers=cred-hdrs
    expect-equals "plain-ok auth=none pauth=none cookie=none" r-down.read-string
  finally:
    c-allow-down.close

  // HTTP-07a: Single-use TLS session ticket consumption.
  tkt-proxy-listener := network.tcp-listen 0
  tkt-proxy-port := tkt-proxy-listener.local-address.port
  ch-sizes := []
  conn-idx := 0
  tkt-proxy-task := task::
    catch:
      while true:
        c-sock := tkt-proxy-listener.accept
        if not c-sock: continue
        idx := conn-idx++
        task::
          s-sock/tcp.Socket? := null
          try:
            catch:
              hdr := c-sock.in.read-bytes 5
              rlen := (hdr[3] << 8) | hdr[4]
              body := c-sock.in.read-bytes rlen
              ch-sizes.add (5 + rlen)
              if idx == 0:
                s-sock = network.tcp-connect "127.0.0.1" port
                s-sock.out.write (hdr + body)
                t-s2c := task::
                  try:
                    catch:
                      while chunk := s-sock.in.read:
                        c-sock.out.write chunk
                  finally:
                    catch: c-sock.close
                while chunk := c-sock.in.read:
                  s-sock.out.write chunk
                t-s2c.cancel
          finally:
            catch: c-sock.close
            if s-sock: catch: s-sock.close

  c-tkt := Client network --trust-roots=anchors
  try:
    r-t1 := c-tkt.get --uri="https://localhost:$tkt-proxy-port/close-me"
    r-t1.read-string
    // Give post-handshake ticket callback a moment if needed, then verify connection 2 offers PSK and connection 3 does not.
    catch: c-tkt.get --uri="https://localhost:$tkt-proxy-port/close-me"
    catch: c-tkt.get --uri="https://localhost:$tkt-proxy-port/close-me"
    expect-equals 3 ch-sizes.size
    expect (ch-sizes[1] as int) > (ch-sizes[0] as int) + 50
    expect-equals (ch-sizes[0] as int) (ch-sizes[2] as int)
  finally:
    c-tkt.close
    tkt-proxy-task.cancel
    catch: tkt-proxy-listener.close

  // HTTP-07b: --tls-config defaults ALPN to ["http/1.1"] when empty.
  alpn-client := Client network --tls-config=(tls13.ClientConfig --trust-roots=anchors)
  try:
    r-alpn := alpn-client.get --uri="https://localhost:$port/alpn"
    expect-equals "http/1.1" r-alpn.read-string
  finally:
    alpn-client.close

  // HTTP-07c: Starting a new request while a previous streaming Response is undrained closes old socket cleanly.
  c-leak := Client network --trust-roots=anchors
  try:
    r-undrained := c-leak.get --uri="https://localhost:$port/chunked"
    r-next := c-leak.get --uri="https://localhost:$port/json"
    expect-equals 200 r-next.status-code
    r-next.drain
    err-old := catch: r-undrained.read-all
    expect-not-null err-old
    r-after := c-leak.get --uri="https://localhost:$port/json"
    expect-equals 200 r-after.status-code
    r-after.drain
  finally:
    c-leak.close

expect-error-contains needle/string [block] -> none:
  err := catch: block.call
  expect-not-null err
  if not (err.stringify.contains needle):
    throw "EXPECTED_ERROR_CONTAINS '$needle' GOT '$err.stringify'"
