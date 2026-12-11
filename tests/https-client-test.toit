// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto.sha1 show sha1
import encoding.base64
import expect show *
import host.directory
import host.file
import host.os
import host.pipe
import http
import https-client show *
import https-client.uri show ParsedUri
import https-server
import io
import monitor
import net
import net.tcp
import system
import tls13

/** Directory containing this test file (works from the package root and from tests/). */
tests-dir -> string:
  path := system.program-path
  slash := path.index-of --last "/"
  return slash > 0 ? path[..slash] : "."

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

    // 10b. Audit 2 regression tests (C1..C11).
    test-audit-fixes network anchors port

    // 11. Verify zero legacy TLS dependencies in lockfile & WebSocket -O2 tree-shaking.
    lock-txt := (file.read-contents "$tests-dir/../package.lock").to-string
    expect-not (lock-txt.contains "pkg-http")
    expect-not (lock-txt.contains "certificate-roots")
    verify-websocket-tree-shaking tmp

    // 12. Live Cloudflare Tunnel end-to-end check against iot-cert.hexe.monster
    //     (only with HTTPS_CLIENT_LIVE_TEST=1).
    if (os.env.get "HTTPS_CLIENT_LIVE_TEST") == "1":
      test-live-cloudflare network
    else:
      print "skipping live Cloudflare HTTPS test (set HTTPS_CLIENT_LIVE_TEST=1 to enable)"

    print "https-client-test: ALL PASSED"
  finally:
    if server: catch: server.close
    if plain-http: catch: plain-http.close
    if plain-tcp: catch: plain-tcp.close
    network.close
    catch: directory.rmdir tmp --recursive

verify-websocket-tree-shaking tmp/string -> none:
  // The sources must live below tests/ so that `import https-client` resolves via tests/package.lock.
  local-tmp := directory.mkdtemp "$tests-dir/.tmp-shake-"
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
    // The WebSocket GUID string only exists in web-socket.toit: it must be absent
    // from the REST-only snapshot (i.e. the WebSocket code was tree-shaken out).
    guid := "258EAFA5-E914-47DA-95CA-C5AB0DC85B11".to-byte-array
    expect-not (contains-bytes (file.read-contents rest-snap) guid)
    expect (contains-bytes (file.read-contents ws-snap) guid)
    print "tree-shake snapshot sizes: rest_only=$rest-size B, with_websocket=$ws-size B (delta=$(ws-size - rest-size) B)"
  finally:
    catch: directory.rmdir local-tmp --recursive

contains-bytes haystack/ByteArray needle/ByteArray -> bool:
  first := needle[0]
  pos := 0
  while true:
    idx := haystack.index-of first --from=pos
    if idx < 0 or idx + needle.size > haystack.size: return false
    if haystack[idx..idx + needle.size] == needle: return true
    pos = idx + 1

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

/**
Minimal scripted keep-alive HTTP/1.1 server.
The handler is called with `(conn-idx req-idx head body)` and returns either
  `null` (drop the connection without responding) or `[response/string, keep-open/bool]`.
*/
class RawServer_:
  listener_/tcp.ServerSocket
  port/int
  requests/List := []  // [conn-idx, req-idx, head/string, body/ByteArray]
  handler_/Lambda
  task_/Task? := null

  constructor network/net.Client .handler_:
    listener_ = network.tcp-listen 0
    port = listener_.local-address.port
    task_ = task::
      catch:
        conn := 0
        while true:
          // accept may return null spuriously.
          sock := listener_.accept
          if not sock: continue
          idx := conn++
          task:: serve_ sock idx

  serve_ sock/tcp.Socket idx/int -> none:
    try:
      catch:
        n := 0
        while true:
          head := ""
          while true:
            line := sock.in.read-line
            if line == null: return
            if line.is-empty: break
            head += "$line\n"
          body := #[]
          lower := head.to-ascii-lower
          cl := lower.index-of "content-length: "
          if cl >= 0:
            end := lower.index-of "\n" cl
            len := int.parse head[cl + 16..end].trim
            if len > 0: body = sock.in.read-bytes len
          else if lower.contains "transfer-encoding: chunked":
            buf := io.Buffer
            while true:
              size := int.parse sock.in.read-line --radix=16
              if size == 0:
                sock.in.read-line
                break
              buf.write (sock.in.read-bytes size)
              sock.in.read-line
            body = buf.bytes
          requests.add [idx, n, head, body]
          res := handler_.call idx n head body
          n++
          if res == null: return
          sock.out.write (res[0] as string)
          if not res[1]: return
    finally:
      catch: sock.close

  close -> none:
    if task_: task_.cancel
    catch: listener_.close

/** Minimal WebSocket server: each connection takes the next `[extra-headers/string, script/Lambda]`. */
class RawWsServer_:
  listener_/tcp.ServerSocket
  port/int
  scripts/Deque := Deque
  task_/Task? := null

  constructor network/net.Client:
    listener_ = network.tcp-listen 0
    port = listener_.local-address.port
    task_ = task::
      catch:
        while true:
          sock := listener_.accept
          if not sock: continue
          task:: serve_ sock

  serve_ sock/tcp.Socket -> none:
    try:
      catch:
        req-txt := ""
        while true:
          line := sock.in.read-line
          if line == null or line.is-empty: break
          req-txt += "$line\n"
        key-start := (req-txt.index-of "Sec-WebSocket-Key: ") + "Sec-WebSocket-Key: ".size
        key-end := req-txt.index-of "\n" key-start
        ws-key := req-txt[key-start..key-end]
        accept := base64.encode (sha1 "$(ws-key)258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
        spec := scripts.remove-first as List
        sock.out.write "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n$(spec[0])\r\n"
        (spec[1] as Lambda).call sock
    finally:
      catch: sock.close

  close -> none:
    if task_: task_.cancel
    catch: listener_.close

/** Reads one masked client frame from $sock and returns `[opcode, unmasked-payload]`. */
read-client-frame sock/tcp.Socket -> List:
  b0 := sock.in.read-byte
  b1 := sock.in.read-byte
  expect (b1 & 0x80) != 0
  len := b1 & 0x7f
  if len == 126: len = sock.in.big-endian.read-uint16
  else if len == 127: len = sock.in.big-endian.read-int64
  mask := sock.in.read-bytes 4
  payload := len == 0 ? #[] : sock.in.read-bytes len
  payload.size.repeat: payload[it] ^= mask[it & 3]
  return [b0 & 0x0f, payload]

OK-RESPONSE ::= "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

test-audit-fixes network/net.Client anchors/List port/int -> none:
  // C1: a late Response.close after EOF must not kill the pooled socket now used by a later response.
  srv := RawServer_ network:: | conn req head body | [OK-RESPONSE, true]
  c := Client network --allow-http=true
  try:
    r1 := c.get --uri="http://127.0.0.1:$srv.port/one"
    expect-equals "ok" r1.read-string
    r2 := c.get --uri="http://127.0.0.1:$srv.port/two"
    r1.close
    expect-equals "ok" r2.read-string
    r2.close
    r3 := c.get --uri="http://127.0.0.1:$srv.port/three"
    expect-equals "ok" r3.read-string
    expect-equals 3 srv.requests.size
    srv.requests.do: | r/List | expect-equals 0 r[0]  // All on the first connection.
    // C11: User-Agent from the version constant.
    expect ((srv.requests[0][2] as string).contains "User-Agent: toit-https-client/0.2.0\n")
  finally:
    c.close
    srv.close

  // C2 + C9: cross-origin 303 strips Host, sensitive headers and body headers.
  target := RawServer_ network:: | conn req head body | [OK-RESPONSE, false]
  redir := RawServer_ network:: | conn req head body |
    ["HTTP/1.1 303 See Other\r\nLocation: http://127.0.0.1:$target.port/target\r\nContent-Length: 0\r\n\r\n", false]
  c = Client network --allow-http=true --sensitive-headers=["X-Api-Key"]
  try:
    hdrs := Headers
    hdrs.set "Host" "internal.example"
    hdrs.set "X-Api-Key" "secret"
    hdrs.set "Authorization" "Bearer x"
    hdrs.set "Content-Language" "en"
    hdrs.set "X-Keep" "1"
    r := c.post "abc" --uri="http://127.0.0.1:$redir.port/start" --headers=hdrs --content-type="text/plain"
    expect-equals "ok" r.read-string
    first-head := redir.requests[0][2] as string
    expect (first-head.starts-with "POST /start")
    expect (first-head.contains "Host: internal.example")
    head := target.requests[0][2] as string
    expect (head.starts-with "GET /target HTTP/1.1")
    expect (head.contains "Host: 127.0.0.1:$target.port\n")
    expect-not (head.contains "internal.example")
    expect-not (head.contains "secret")
    expect-not (head.contains "Authorization")
    expect-not (head.to-ascii-lower.contains "content-")
    expect-not (head.to-ascii-lower.contains "transfer-encoding")
    expect (head.contains "X-Keep: 1")
  finally:
    c.close
    redir.close
    target.close

  // C2: same-origin 303 after POST also drops body framing headers (no hang / desync).
  same := RawServer_ network:: | conn req head body |
    if req == 0:
      ["HTTP/1.1 303 See Other\r\nLocation: ../json?x=1\r\nContent-Length: 0\r\n\r\n", true]
    else:
      [OK-RESPONSE, true]
  c = Client network --allow-http=true
  try:
    hdrs := Headers
    hdrs.set "Content-Length" "3"
    r := c.post "abc" --uri="http://127.0.0.1:$same.port/a/b/start" --headers=hdrs
    expect-equals "ok" r.read-string
    head := same.requests[1][2] as string
    // C9: RFC 3986 dot-segment resolution.
    expect (head.starts-with "GET /a/json?x=1 HTTP/1.1")
    expect-not (head.to-ascii-lower.contains "content-length")
  finally:
    c.close
    same.close

  // C3: 307 with a streaming body returns the redirect response with an intact body.
  r307 := RawServer_ network:: | conn req head body |
    ["HTTP/1.1 307 Temporary Redirect\r\nLocation: /other\r\nContent-Length: 13\r\n\r\nredirect-body", true]
  c = Client network --allow-http=true
  try:
    stream := ChunkStream_ ["abc".to-byte-array]
    r := c.post stream --uri="http://127.0.0.1:$r307.port/up"
    expect-equals 307 r.status-code
    expect-equals "redirect-body" r.read-string
    expect-equals 1 r307.requests.size
  finally:
    c.close
    r307.close

  // C4: stale keep-alive socket + POST is retried once on a fresh connection when
  // the peer closes before any status byte.
  stale := RawServer_ network:: | conn req head body |
    (conn == 0 and req == 1) ? null : [OK-RESPONSE, true]
  c = Client network --allow-http=true
  try:
    expect-equals "ok" (c.get --uri="http://127.0.0.1:$stale.port/warm").read-string
    r := c.post "data" --uri="http://127.0.0.1:$stale.port/post"
    expect-equals "ok" r.read-string
    expect-equals 3 stale.requests.size
    expect-equals 1 stale.requests[2][0]
    expect ((stale.requests[2][2] as string).starts-with "POST /post")
    expect-equals "data" (stale.requests[2][3] as ByteArray).to-string
  finally:
    c.close
    stale.close

  // C4: idle sockets older than the server's Keep-Alive timeout (minus 1 s margin) are not reused.
  ka := RawServer_ network:: | conn req head body |
    ["HTTP/1.1 200 OK\r\nKeep-Alive: timeout=2\r\nContent-Length: 2\r\n\r\nok", true]
  c = Client network --allow-http=true
  try:
    expect-equals "ok" (c.get --uri="http://127.0.0.1:$ka.port/1").read-string
    expect-equals "ok" (c.post "x" --uri="http://127.0.0.1:$ka.port/2").read-string
    sleep --ms=1100
    expect-equals "ok" (c.post "y" --uri="http://127.0.0.1:$ka.port/3").read-string
    expect-equals 3 ka.requests.size
    expect-equals 0 ka.requests[1][0]  // Reused while fresh.
    expect-equals 1 ka.requests[2][0]  // Fresh connection after the limit.
  finally:
    c.close
    ka.close

  // C5: default body cap, Content-Length pre-check, streaming JSON.
  expect-equals 32_768 Response.DEFAULT-MAX-BODY-SIZE
  json-srv := RawServer_ network:: | conn req head body |
    path := (head.split " ")[1]
    if path == "/cl":
      ["HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n$("x" * 100)", true]
    else if path == "/json":
      ["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"a\":\r\n6\r\n [1,2]\r\n3\r\n}  \r\n0\r\n\r\n", true]
    else if path == "/trailing":
      ["HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{\"a\":1} x", true]
    else:
      ["HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40\r\n[$("1," * 31)1]\r\n0\r\n\r\n", true]
  c = Client network --allow-http=true
  try:
    r := c.get --uri="http://127.0.0.1:$json-srv.port/cl"
    expect-error-contains "RESPONSE_TOO_LARGE": r.read-all --max-size=10
    r = c.get --uri="http://127.0.0.1:$json-srv.port/cl"
    expect-equals 100 r.read-all.size
    r = c.get --uri="http://127.0.0.1:$json-srv.port/json"
    expect-equals [1, 2] (r.json as Map)["a"]
    r = c.get --uri="http://127.0.0.1:$json-srv.port/trailing"
    expect-error-contains "INVALID_JSON": r.json
    r = c.get --uri="http://127.0.0.1:$json-srv.port/big"
    expect-error-contains "RESPONSE_TOO_LARGE": r.json --max-size=16
  finally:
    c.close
    json-srv.close

  // C8: status codes must be exactly three digits in 100..599.
  bad-status := Deque
  ["HTTP/1.1 -1 X", "HTTP/1.1 0099 X", "HTTP/1.1 600 X", "HTTP/1.1 20 X", "HTTP/1.1 2x0 X"].do: bad-status.add it
  status-srv := RawServer_ network:: | conn req head body |
    ["$(bad-status.remove-first)\r\nContent-Length: 0\r\n\r\n", false]
  c = Client network --allow-http=true
  try:
    5.repeat:
      expect-error-contains "PROTOCOL_ERROR": c.get --uri="http://127.0.0.1:$status-srv.port/s"
  finally:
    c.close
    status-srv.close

  // C6: --write-timeout bounds a stalled upload (server never reads the body).
  stall-listener := network.tcp-listen 0
  stall-port := stall-listener.local-address.port
  stall-task := task::
    catch:
      held := []
      while true:
        s := stall-listener.accept
        if s: held.add s
  c = Client network --allow-http=true --write-timeout=(Duration --ms=300)
  try:
    big := ByteArray 32 * 1024 * 1024
    start := Time.monotonic-us
    err := catch: c.post big --uri="http://127.0.0.1:$stall-port/upload"
    expect-equals DEADLINE-EXCEEDED-ERROR err
    expect (Time.monotonic-us - start) < 10_000_000
  finally:
    c.close
    stall-task.cancel
    catch: stall-listener.close

  // C9: RFC 3986 Section 5.4 reference resolution examples.
  base := ParsedUri.parse "http://a/b/c/d;p?q"
  {
    "g": "/b/c/g", "./g": "/b/c/g", "g/": "/b/c/g/", "/g": "/g", "?y": "/b/c/d;p?y",
    "g?y": "/b/c/g?y", "#s": "/b/c/d;p?q", "g#s": "/b/c/g", "": "/b/c/d;p?q",
    ".": "/b/c/", "./": "/b/c/", "..": "/b/", "../": "/b/", "../g": "/b/g",
    "../..": "/", "../../": "/", "../../g": "/g", "../../../g": "/g", "../../../../g": "/g",
    "/./g": "/g", "/../g": "/g", "g.": "/b/c/g.", ".g": "/b/c/.g", "g..": "/b/c/g..",
    "..g": "/b/c/..g", "./../g": "/b/g", "./g/.": "/b/c/g/", "g/./h": "/b/c/g/h",
    "g/../h": "/b/c/h", "g;x=1/./y": "/b/c/g;x=1/y", "g;x=1/../y": "/b/c/y",
    "g?y/./x": "/b/c/g?y/./x", "g#s/../x": "/b/c/g", "http://a/x/../y": "/y",
  }.do: | ref expected |
    resolved := base.resolve ref
    if resolved.path != expected:
      throw "RESOLVE '$ref': expected '$expected', got '$resolved.path'"
    expect-equals "a" resolved.host
  other := base.resolve "//g"
  expect-equals "g" other.host
  expect-equals "/" other.path

  // C11: --tls-config conflicts are rejected.
  expect-error-contains "INVALID_ARGUMENT":
    Client network --tls-config=(tls13.ClientConfig --trust-roots=anchors) --trust-roots=anchors
  expect-error-contains "INVALID_ARGUMENT":
    Client network --tls-config=(tls13.ClientConfig --trust-roots=anchors) --spki-pins=[#[1]]
  expect-error-contains "INVALID_ARGUMENT":
    Client network --tls-config=(tls13.ClientConfig --trust-roots=anchors) --allow-unsynced-clock
  expect-error-contains "INVALID_ARGUMENT":
    Client network --tls-config=(tls13.ClientConfig --trust-roots=anchors --on-session-ticket=:: null)
  (Client network --tls-config=(tls13.ClientConfig --trust-roots=anchors --on-session-ticket=:: null) --enable-resumption=false).close
  (Client network --trust-roots=anchors --allow-unsynced-clock).close
  h := Headers
  h.add "X" "1"
  (h.get "X").add "2"
  expect-equals ["1"] (h.get "X")

  // C5 + C7: WebSocket against the https-server echo endpoint: multi-byte text not aligned to the
  // 512-byte masking buffer; close waits for the server's close frame.
  c = Client network --trust-roots=anchors
  try:
    ws := c.web-socket --uri="wss://localhost:$port/ws"
    text := "ä€" * 333  // 1665 bytes.
    ws.send-text text
    expect-equals "echo:$text" ws.receive
    bin := ByteArray 1500: it & 0xff
    ws.send-bytes bin
    expect-equals bin ws.receive
    ws.close
    expect-equals 1000 ws.close-code
  finally:
    c.close

  // C7: WebSocket protocol gaps against a scripted server.
  ws-srv := RawWsServer_ network
  c = Client network --allow-http=true
  ws-uri := "ws://127.0.0.1:$ws-srv.port/ws"
  try:
    // Unrequested extension / subprotocol.
    ws-srv.scripts.add ["Sec-WebSocket-Extensions: permessage-deflate\r\n", :: | s | null]
    expect-error-contains "WEBSOCKET_UPGRADE_FAILED": c.web-socket --uri=ws-uri
    ws-srv.scripts.add ["Sec-WebSocket-Protocol: chat\r\n", :: | s | null]
    expect-error-contains "WEBSOCKET_UPGRADE_FAILED": c.web-socket --uri=ws-uri
    // Requested subprotocol is accepted and exposed.
    ws-srv.scripts.add ["Sec-WebSocket-Protocol: chat\r\n", :: | s | sleep --ms=50]
    proto-hdrs := Headers
    proto-hdrs.set "Sec-WebSocket-Protocol" "superchat, chat"
    ws := c.web-socket --uri=ws-uri --headers=proto-hdrs
    expect-equals "chat" ws.protocol
    ws.close --timeout=(Duration --ms=10)

    // EOF without close frame -> abnormal closure 1006.
    ws-srv.scripts.add ["", :: | s | null]
    ws = c.web-socket --uri=ws-uri
    expect-error-contains "WEBSOCKET_ABNORMAL_CLOSURE": ws.receive
    expect-equals 1006 ws.close-code
    expect-null ws.receive
    ws.close

    // Close codes 1012-1014 are valid.
    ws-srv.scripts.add ["", :: | s/tcp.Socket |
      s.out.write #[0x88, 0x05, 0x03, 0xf4, 'b', 'y', 'e']
      sleep --ms=50
    ]
    ws = c.web-socket --uri=ws-uri
    expect-null ws.receive
    expect-equals 1012 ws.close-code
    expect-equals "bye" ws.close-reason
    ws.close

    // close truncates the reason at a UTF-8 boundary and waits for the server's close frame.
    client-close := monitor.Latch
    ws-srv.scripts.add ["", :: | s/tcp.Socket |
      frame := read-client-frame s
      client-close.set frame
      sleep --ms=100
      s.out.write #[0x88, 0x02, 0x03, 0xe8]
      sleep --ms=50
    ]
    ws = c.web-socket --uri=ws-uri
    start := Time.monotonic-us
    ws.close --code=1001 --reason=("ä" * 100)
    elapsed-ms := (Time.monotonic-us - start) / 1000
    expect elapsed-ms >= 90
    expect elapsed-ms < 900
    expect-equals 1000 ws.close-code
    frame := client-close.get as List
    expect-equals 0x8 frame[0]
    payload := frame[1] as ByteArray
    expect-equals 2 + 122 payload.size
    expect-equals 1001 ((payload[0] << 8) | payload[1])
    expect-equals ("ä" * 61) payload[2..].to-string
  finally:
    c.close
    ws-srv.close
