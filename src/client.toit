// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import encoding.json
import io
import net
import net.tcp
import tls13

import .body-readers show ChunkedReader EmptyReader FixedLengthReader UntilEofReader read-crlf-line read-response-headers
import .headers show Headers
import .response show Response
import .uri show ParsedUri
import .web-socket show WebSocket

GET    ::= "GET"
POST   ::= "POST"
PUT    ::= "PUT"
DELETE ::= "DELETE"
HEAD   ::= "HEAD"
PATCH  ::= "PATCH"

/**
Low-RAM HTTP/1.1 & HTTPS/1.1 client built on pure-Toit `tls13` with zero `pkg-http`
or `lib/tls` dependencies.

Maintains a single keep-alive socket per active origin and a 4-entry LRU cache of
TLS 1.3 `NewSessionTicket` PSKs for rapid session resumption across reconnects.
*/
class Client:
  static DEFAULT-CONNECT-TIMEOUT ::= Duration --s=15
  static DEFAULT-READ-TIMEOUT ::= Duration --s=30
  static DEFAULT-MAX-HEADER-SIZE ::= 8192
  static DEFAULT-MAX-REDIRECTS ::= 5
  static MAX-TICKET-CACHE-SIZE_ ::= 4
  static CORK-BODY-THRESHOLD_ ::= 1024

  network_/tcp.Interface
  owned-network_/net.Client? := null
  base-tls-config_/tls13.ClientConfig?
  trust-roots_/List?
  spki-pins_/List
  allow-http_/bool
  follow-redirects_/bool
  max-redirects_/int
  max-header-size_/int
  connect-timeout_/Duration
  read-timeout_/Duration
  enable-resumption_/bool

  idle-socket_/tcp.Socket? := null
  idle-origin_/string? := null
  body-active_/bool := false

  ticket-keys_/List := []
  ticket-map_/Map := {:}  // "host:port" -> tls13.ClientSessionTicket
  closed_/bool := false

  /**
  Constructs an HTTPS/1.1 client over $network (opening `net.open` automatically
  if omitted).
  */
  constructor
      network/tcp.Interface?=null
      --tls-config/tls13.ClientConfig?=null
      --trust-roots/List?=null
      --spki-pins/List=[]
      --allow-http/bool=false
      --follow-redirects/bool=true
      --max-redirects/int=DEFAULT-MAX-REDIRECTS
      --max-header-size/int=DEFAULT-MAX-HEADER-SIZE
      --connect-timeout/Duration=DEFAULT-CONNECT-TIMEOUT
      --read-timeout/Duration=DEFAULT-READ-TIMEOUT
      --enable-resumption/bool=true:
    if network:
      network_ = network
    else:
      owned := net.open
      owned-network_ = owned
      network_ = owned
    base-tls-config_ = tls-config
    trust-roots_ = trust-roots
    spki-pins_ = spki-pins
    allow-http_ = allow-http
    follow-redirects_ = follow-redirects
    max-redirects_ = max-redirects
    max-header-size_ = max-header-size
    connect-timeout_ = connect-timeout
    read-timeout_ = read-timeout
    enable-resumption_ = enable-resumption

  /** Sends a `GET` request. */
  get
      --uri/string
      --headers/Headers?=null -> Response:
    return request GET null --uri=uri --headers=headers

  /** Sends a `HEAD` request. */
  head
      --uri/string
      --headers/Headers?=null -> Response:
    return request HEAD null --uri=uri --headers=headers

  /** Sends a `DELETE` request with optional $body. */
  delete
      --uri/string
      --body/any=null
      --headers/Headers?=null
      --content-type/string?=null -> Response:
    return request DELETE body --uri=uri --headers=headers --content-type=content-type

  /** Sends a `POST` request with raw $body (`string`, `ByteArray`, `io.Data`, `io.Reader`, or `null`). */
  post
      body/any=null
      --uri/string
      --headers/Headers?=null
      --content-type/string?=null -> Response:
    return request POST body --uri=uri --headers=headers --content-type=content-type

  /** Sends a JSON `POST` request encoding $payload. */
  post-json
      payload/any
      --uri/string
      --headers/Headers?=null -> Response:
    return send-json_ POST payload --uri=uri --headers=headers

  /** Sends a `PUT` request with raw $body. */
  put
      body/any=null
      --uri/string
      --headers/Headers?=null
      --content-type/string?=null -> Response:
    return request PUT body --uri=uri --headers=headers --content-type=content-type

  /** Sends a JSON `PUT` request encoding $payload. */
  put-json
      payload/any
      --uri/string
      --headers/Headers?=null -> Response:
    return send-json_ PUT payload --uri=uri --headers=headers

  send-json_ method/string payload/any --uri/string --headers/Headers? -> Response:
    encoded := json.encode payload
    return request method encoded --uri=uri --headers=headers --content-type="application/json"

  /**
  Sends an HTTP/1.1 request to $uri with $method and optional $body (`null`,
  `io.Data`, or streaming `io.Reader`).
  */
  request
      method/string
      body/any=null
      --uri/string
      --headers/Headers?=null
      --content-type/string?=null -> Response:
    if closed_: throw "CLIENT_CLOSED"
    parsed := ParsedUri.parse uri
    if parsed.is-websocket:
      throw "INVALID_URI: use web-socket for ws:// or wss:// URIs"
    check-scheme-allowed_ parsed

    current-method := method
    current-body := body
    current-content-type := content-type
    current-headers := headers ? headers.copy : Headers
    current-uri := parsed

    redirects := 0
    while true:
      resp := execute-single_ current-method current-uri current-headers current-body current-content-type
      if follow-redirects_ and is-redirect_ resp.status-code:
        loc := resp.headers.single "Location"
        if loc and redirects < max-redirects_:
          redirects++
          resp.drain
          next-uri := current-uri.resolve loc
          if next-uri.is-websocket:
            throw "INVALID_REDIRECT: cannot redirect HTTP to WebSocket"
          if current-uri.is-tls and not next-uri.is-tls and not allow-http_:
            throw "INSECURE_REDIRECT: refused HTTPS to HTTP downgrade to $next-uri.host"
          if next-uri.origin-key != current-uri.origin-key:
            current-headers.remove "Authorization"
            current-headers.remove "Cookie"
          // Convert 303 (or 301/302 on POST) to bodyless GET per RFC 9110.
          if resp.status-code == 303 or ((resp.status-code == 301 or resp.status-code == 302) and current-method == POST):
            current-method = GET
            current-body = null
            current-content-type = null
          else if current-body is io.Reader:
            // Streaming reader cannot be replayed across a 307/308 redirect.
            return resp
          current-uri = next-uri
          continue
      return resp

  /**
  Opens a client WebSocket (`wss://`, or `ws://` if `--allow-http=true`).
  When this method is never called, WebSocket code is removed by Toit's `-O2` tree-shaker.
  */
  web-socket
      --uri/string
      --headers/Headers?=null
      --max-message-size/int=65_536 -> WebSocket:
    if closed_: throw "CLIENT_CLOSED"
    parsed := ParsedUri.parse uri
    if not parsed.is-websocket:
      throw "INVALID_URI: expected wss:// or ws:// URI"
    check-scheme-allowed_ parsed
    close-idle-socket_
    sock := connect-socket_ parsed
    try:
      ws := WebSocket.upgrade sock parsed
          --headers=headers
          --max-header-size=max-header-size_
          --max-message-size=max-message-size
          --read-timeout=read-timeout_
      return ws
    finally: | is-exception _ |
      if is-exception: catch: sock.close

  /** Closes the client, clearing cached TLS resumption tickets and any open socket. */
  close -> none:
    if closed_: return
    closed_ = true
    close-idle-socket_
    ticket-map_.do: | _ ticket |
      (ticket as tls13.ClientSessionTicket).clear
    ticket-map_.clear
    ticket-keys_.clear
    if owned-network_:
      catch: owned-network_.close
      owned-network_ = null

  execute-single_
      method/string
      uri/ParsedUri
      headers/Headers
      body/any
      content-type/string? -> Response:
    if body-active_:
      // Previous streaming response was not drained; tear down its connection cleanly.
      close-idle-socket_
      body-active_ = false

    can-retry := (body == null or body is io.Data) and is-idempotent_ method
    reused := false
    sock := take-reusable-socket_ uri
    if sock:
      reused = true
    else:
      sock = connect-socket_ uri

    while true:
      err := catch --unwind=(: not (reused and can-retry)):
        return perform-on-socket_ sock method uri headers body content-type
      // Stale keep-alive socket closed by peer before responding -> retry once on fresh socket.
      catch: sock.close
      reused = false
      sock = connect-socket_ uri
    unreachable

  perform-on-socket_
      sock/tcp.Socket
      method/string
      uri/ParsedUri
      headers/Headers
      body/any
      content-type/string? -> Response:
    completed := false
    try:
      with-timeout read-timeout_:
        send-request_ sock method uri headers body content-type

        status-line := read-crlf-line sock.in --max-len=max-header-size_
        while true:
          if status-line == null:
            throw "UNEXPECTED_EOF: peer closed connection before HTTP status line"
          if not status-line.starts-with "HTTP/1.":
            throw "PROTOCOL_ERROR: unsupported HTTP status line '$status-line'"
          sp1 := status-line.index-of " "
          if sp1 < 0: throw "PROTOCOL_ERROR: malformed HTTP status line"
          rest := status-line[sp1 + 1..]
          sp2 := rest.index-of " "
          code := int.parse (sp2 >= 0 ? rest[..sp2] : rest)
          reason := sp2 >= 0 ? rest[sp2 + 1..].trim : ""
          resp-headers := read-response-headers sock.in
              --max-header-size=max-header-size_
              --initial-bytes=(status-line.size + 2)

          // Consume interim 1xx responses (e.g. 100 Continue).
          if code >= 100 and code < 200 and code != 101:
            status-line = read-crlf-line sock.in --max-len=max-header-size_
            continue

          keep-alive := should-keep-alive_ status-line resp-headers
          te := resp-headers.single "Transfer-Encoding"
          cl := resp-headers.single "Content-Length"
          is-chunked := te != null and (te.to-ascii-lower.contains "chunked")
          no-body := method == HEAD or (code >= 100 and code < 200) or code == 204 or code == 304

          on-eof := ::
            body-active_ = false
            if keep-alive and not closed_:
              idle-socket_ = sock
              idle-origin_ = uri.origin-key
            else:
              catch: sock.close

          abort-cb := ::
            body-active_ = false
            if identical idle-socket_ sock:
              idle-socket_ = null
              idle-origin_ = null
            catch: sock.close

          body-reader/io.Reader := ?
          body-active_ = true
          if no-body:
            body-reader = EmptyReader --on-complete=on-eof
          else if is-chunked:
            body-reader = ChunkedReader sock.in --max-trailer-size=max-header-size_ --on-complete=on-eof
          else if cl != null:
            content-len := int.parse cl.trim
            if content-len < 0: throw "PROTOCOL_ERROR: negative Content-Length"
            body-reader = FixedLengthReader sock.in content-len --on-complete=on-eof
          else:
            // EOF-delimited response cannot safely keep socket alive.
            body-reader = UntilEofReader sock.in --on-complete=(::
              body-active_ = false
              catch: sock.close
            )

          completed = true
          return Response
              --status-code=code
              --status-message=reason
              --headers=resp-headers
              --body=body-reader
              --abort-callback=abort-cb
    finally:
      if not completed:
        body-active_ = false
        catch: sock.close
    unreachable

  send-request_
      sock/tcp.Socket
      method/string
      uri/ParsedUri
      headers/Headers
      body/any
      content-type/string? -> none:
    is-stream := body is io.Reader
    has-data := body != null and not is-stream
    data-size := has-data ? (body as io.Data).byte-size : 0

    hdr-buf := io.Buffer
    hdr-buf.write "$method $uri.path HTTP/1.1\r\n"
    if not headers.contains "Host":
      hdr-buf.write "Host: $uri.host-header\r\n"
    if not headers.contains "User-Agent":
      hdr-buf.write "User-Agent: toit-https-client/0.1\r\n"
    if not headers.contains "Connection":
      hdr-buf.write "Connection: keep-alive\r\n"
    if content-type and not headers.contains "Content-Type":
      hdr-buf.write "Content-Type: $content-type\r\n"

    headers.do: | name value |
      lower := name.to-ascii-lower
      if is-stream and lower == "content-length": continue.do
      hdr-buf.write "$name: $value\r\n"

    if is-stream:
      if not headers.contains "Transfer-Encoding":
        hdr-buf.write "Transfer-Encoding: chunked\r\n"
    else if (has-data or method == POST or method == PUT or method == PATCH) and not headers.contains "Content-Length":
      hdr-buf.write "Content-Length: $data-size\r\n"
    hdr-buf.write "\r\n"

    sock.no-delay = false
    sock.out.write hdr-buf.bytes
    if has-data and data-size > 0:
      data := body as io.Data
      if data-size <= CORK-BODY-THRESHOLD_:
        sock.out.write data
        sock.no-delay = true
      else:
        sock.no-delay = true
        sock.out.write data
    else:
      sock.no-delay = true

    if is-stream:
      reader := body as io.Reader
      while chunk := reader.read:
        if chunk.size > 0:
          sock.no-delay = false
          sock.out.write "$(chunk.size.to-string --radix=16)\r\n"
          sock.out.write chunk
          sock.out.write "\r\n"
          sock.no-delay = true
      sock.out.write "0\r\n\r\n"

  connect-socket_ uri/ParsedUri -> tcp.Socket:
    raw/tcp.Socket? := null
    with-timeout connect-timeout_:
      raw = network_.tcp-connect uri.host uri.port
      if not uri.is-tls:
        return raw
      cfg := build-tls-config_ uri
      tls-sock := tls13.Socket.client raw --server-name=uri.host --config=cfg
      tls-sock.handshake
      return tls-sock
    unreachable

  build-tls-config_ uri/ParsedUri -> tls13.ClientConfig:
    cache-key := "$uri.host:$uri.port"
    cached-ticket := enable-resumption_ ? (ticket-map_.get cache-key) : null
    on-ticket := enable-resumption_
        ? (:: | ticket/tls13.ClientSessionTicket | store-ticket_ cache-key ticket)
        : (base-tls-config_ ? base-tls-config_.on-session-ticket : null)

    if base-tls-config_:
      return tls13.ClientConfig
          --cipher-suites=base-tls-config_.cipher-suites
          --preferred-groups=base-tls-config_.preferred-groups
          --signature-algorithms=base-tls-config_.signature-algorithms
          --alpn-protocols=(uri.is-websocket ? ["http/1.1"] : base-tls-config_.alpn-protocols)
          --trust-roots=base-tls-config_.trust-roots
          --spki-pins=base-tls-config_.spki-pins
          --handshake-timeout=base-tls-config_.handshake-timeout
          --record-size-limit=base-tls-config_.record-size-limit
          --max-certificate-chain-size=base-tls-config_.max-certificate-chain-size
          --session-ticket=(cached-ticket or base-tls-config_.session-ticket)
          --on-session-ticket=on-ticket
          --verify-time=base-tls-config_.verify-time
          --verify-hostname=base-tls-config_.verify-hostname
          --require-close-notify=base-tls-config_.require-close-notify

    return tls13.ClientConfig
        --alpn-protocols=["http/1.1"]
        --trust-roots=trust-roots_
        --spki-pins=spki-pins_
        --session-ticket=cached-ticket
        --on-session-ticket=on-ticket

  store-ticket_ key/string ticket/tls13.ClientSessionTicket -> none:
    if closed_:
      ticket.clear
      return
    old := ticket-map_.get key
    if old:
      (old as tls13.ClientSessionTicket).clear
      ticket-keys_.remove key
    else if ticket-keys_.size >= MAX-TICKET-CACHE-SIZE_:
      evict := ticket-keys_.first as string
      ticket-keys_.remove --at=0
      evicted := ticket-map_.get evict
      if evicted: (evicted as tls13.ClientSessionTicket).clear
      ticket-map_.remove evict
    ticket-keys_.add key
    ticket-map_[key] = ticket

  take-reusable-socket_ uri/ParsedUri -> tcp.Socket?:
    sock := idle-socket_
    if not sock: return null
    idle-socket_ = null
    origin := idle-origin_
    idle-origin_ = null
    if origin != uri.origin-key:
      catch: sock.close
      return null
    return sock

  close-idle-socket_ -> none:
    if idle-socket_:
      s := idle-socket_
      idle-socket_ = null
      idle-origin_ = null
      catch: s.close

  check-scheme-allowed_ uri/ParsedUri -> none:
    if not uri.is-tls and not allow-http_:
      throw "INSECURE_SCHEME: plain HTTP/WS requires --allow-http=true"

  static is-redirect_ status/int -> bool:
    return status == 301 or status == 302 or status == 303 or status == 307 or status == 308

  static is-idempotent_ method/string -> bool:
    return method == GET or method == HEAD or method == PUT or method == DELETE

  static should-keep-alive_ status-line/string headers/Headers -> bool:
    conn := headers.single "Connection"
    if conn:
      lower := conn.to-ascii-lower
      if lower.contains "close": return false
      if lower.contains "keep-alive": return true
    return status-line.starts-with "HTTP/1.1 "
