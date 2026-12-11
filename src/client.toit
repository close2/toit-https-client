// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import encoding.json
import io
import monitor
import net
import net.tcp
import tls13

import .body-readers show ChunkedReader EmptyReader FixedLengthReader TimedBodyReader UntilEofReader parse-status-line read-crlf-line read-response-headers
import .constants as constants
import .headers show Headers is-valid-http-token trim-ows validate-header-name validate-header-value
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

# Concurrency
A $Client serves one request at a time and keeps at most one response body
  in flight: starting a new request (or a WebSocket) aborts the connection of a
  previous response whose body has not been read to the end. Requests from
  several tasks are serialized, but a task that has not finished reading its
  body will see it aborted when another task starts a request. Use one $Client
  per task if requests must overlap.

# Retries
A request on a reused keep-alive connection is retried once on a fresh
  connection if the connection fails (EOF, reset, TLS error) before any byte of
  the response status line has arrived, provided the body is replayable (`null`
  or `io.Data`, not an `io.Reader`). This also applies to non-idempotent methods
  such as `POST`. To make this safe, idle connections older than the server's
  `Keep-Alive: timeout=` (minus a 1 s margin), or older than
  $DEFAULT-IDLE-REUSE-LIMIT for non-idempotent/streaming requests when the
  server did not announce a timeout, are never reused.

# Clock
Certificate validity checks need a synced wall clock. On ESP32 sync the clock
  (e.g. via NTP) before the first HTTPS request, or pass
  `--allow-unsynced-clock` to skip validity-period checks while the clock is
  obviously unset.
*/
class Client:
  static DEFAULT-CONNECT-TIMEOUT ::= Duration --s=15
  static DEFAULT-READ-TIMEOUT ::= constants.DEFAULT-READ-TIMEOUT
  static DEFAULT-WRITE-TIMEOUT ::= constants.DEFAULT-WRITE-TIMEOUT
  static DEFAULT-MAX-HEADER-SIZE ::= constants.DEFAULT-MAX-HEADER-SIZE
  static DEFAULT-MAX-REDIRECTS ::= 5
  /**
  Maximum idle age of a keep-alive connection that is reused for a
    non-idempotent or non-replayable request when the server did not send
    `Keep-Alive: timeout=`.
  */
  static DEFAULT-IDLE-REUSE-LIMIT ::= Duration --s=4
  static KEEP-ALIVE-MARGIN-MS_ ::= 1000
  static MAX-KEEP-ALIVE-TIMEOUT-S_ ::= 3600
  static MAX-TICKET-CACHE-SIZE_ ::= 4
  static MAX-REDIRECT-DRAIN-BYTES_ ::= 4096
  static CORK-BODY-THRESHOLD_ ::= 1024
  static WRITE-SLICE-SIZE_ ::= 16_384
  static ALWAYS-SENSITIVE-HEADERS_ ::= ["authorization", "proxy-authorization", "cookie"]

  network_/tcp.Interface
  owned-network_/net.Client? := null
  base-tls-config_/tls13.ClientConfig?
  trust-roots_/List?
  spki-pins_/List
  allow-http_/bool
  allow-insecure-redirects_/bool
  follow-redirects_/bool
  max-redirects_/int
  max-header-size_/int
  connect-timeout_/Duration
  read-timeout_/Duration
  write-timeout_/Duration
  enable-resumption_/bool
  allow-unsynced-clock_/bool
  sensitive-headers_/List  // Lower-case header names stripped on cross-origin redirects.

  request-mutex_/monitor.Mutex := monitor.Mutex
  state-mutex_/monitor.Mutex := monitor.Mutex
  ticket-mutex_/monitor.Mutex := monitor.Mutex

  idle-socket_/tcp.Socket? := null
  idle-origin_/string? := null
  idle-since-us_/int := 0
  idle-limit-ms_/int? := null  // From the server's `Keep-Alive: timeout=`, minus a margin.
  active-socket_/tcp.Socket? := null
  active-gen_/int := 0

  ticket-keys_/List := []
  ticket-map_/Map := {:}  // "host:port" -> tls13.ClientSessionTicket
  closed_/bool := false

  /**
  Constructs an HTTPS/1.1 client over $network (opening `net.open` automatically
  if omitted).

  $tls-config replaces the default TLS configuration completely. It cannot be
    combined with $trust-roots, $spki-pins or $allow-unsynced-clock (set them in
    the config instead); when $enable-resumption is true the client installs its
    own ticket callback, so a config with `on-session-ticket` is rejected too.

  $read-timeout bounds each blocking read (status line and headers together, then
    each body read). $write-timeout bounds each individual socket write (request
    head, each 16 KB slice of an `io.Data` body, each chunk of an `io.Reader`
    body), so large uploads are not capped by $read-timeout.

  $sensitive-headers lists extra header names (e.g. `"X-Api-Key"`) that, like
    `Authorization`, `Proxy-Authorization` and `Cookie`, are removed when a
    redirect leaves the original origin. `Host` is always removed on such redirects.

  $allow-unsynced-clock is forwarded to `tls13.ClientConfig` (see the class
    documentation about clocks on ESP32).
  */
  constructor
      network/tcp.Interface?=null
      --tls-config/tls13.ClientConfig?=null
      --trust-roots/List?=null
      --spki-pins/List=[]
      --allow-http/bool=false
      --allow-insecure-redirects/bool=false
      --follow-redirects/bool=true
      --max-redirects/int=DEFAULT-MAX-REDIRECTS
      --max-header-size/int=DEFAULT-MAX-HEADER-SIZE
      --connect-timeout/Duration=DEFAULT-CONNECT-TIMEOUT
      --read-timeout/Duration=DEFAULT-READ-TIMEOUT
      --write-timeout/Duration=DEFAULT-WRITE-TIMEOUT
      --enable-resumption/bool=true
      --allow-unsynced-clock/bool=false
      --sensitive-headers/List=[]:
    if tls-config:
      if trust-roots or not spki-pins.is-empty:
        throw "INVALID_ARGUMENT: --tls-config cannot be combined with --trust-roots or --spki-pins; set them in the tls13.ClientConfig"
      if allow-unsynced-clock:
        throw "INVALID_ARGUMENT: --tls-config cannot be combined with --allow-unsynced-clock; set it in the tls13.ClientConfig"
      if enable-resumption and tls-config.on-session-ticket:
        throw "INVALID_ARGUMENT: tls13.ClientConfig.on-session-ticket is never called with --enable-resumption=true; pass --enable-resumption=false to use your own callback"
    sensitive := ALWAYS-SENSITIVE-HEADERS_.copy
    sensitive-headers.do: | name/string |
      validate-header-name name
      lower := name.to-ascii-lower
      if not sensitive.contains lower: sensitive.add lower
    sensitive-headers_ = sensitive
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
    allow-insecure-redirects_ = allow-insecure-redirects
    follow-redirects_ = follow-redirects
    max-redirects_ = max-redirects
    max-header-size_ = max-header-size
    connect-timeout_ = connect-timeout
    read-timeout_ = read-timeout
    write-timeout_ = write-timeout
    enable-resumption_ = enable-resumption
    allow-unsynced-clock_ = allow-unsynced-clock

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
    if not is-valid-http-token method:
      throw "INVALID_HTTP_METHOD: '$method'"
    if content-type:
      validate-header-value content-type
    request-mutex_.do:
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
        if not (follow-redirects_ and is-redirect_ resp.status-code): return resp
        loc := resp.headers.single "Location"
        if not loc or redirects >= max-redirects_: return resp
        status := resp.status-code
        // RFC 9110 15.4: 303 (except for HEAD) and 301/302 after POST become a bodyless GET.
        to-get := (status == 303 and current-method != HEAD) or
            ((status == 301 or status == 302) and current-method == POST)
        if not to-get and current-body is io.Reader:
          // A streaming body cannot be replayed across a 307/308 redirect:
          // return the redirect response with its body still unread.
          return resp
        next-uri/ParsedUri? := null
        ok := false
        try:
          next-uri = current-uri.resolve loc
          if next-uri.is-websocket:
            throw "INVALID_REDIRECT: cannot redirect HTTP to WebSocket"
          if current-uri.is-tls and not next-uri.is-tls and not allow-insecure-redirects_:
            throw "INSECURE_REDIRECT: refused HTTPS to HTTP downgrade to $next-uri.host"
          if not (current-uri.is-tls and not next-uri.is-tls and allow-insecure-redirects_):
            check-scheme-allowed_ next-uri
          ok = true
        finally:
          if not ok: resp.close
        redirects++
        drain-for-redirect_ resp
        if next-uri.origin-key != current-uri.origin-key:
          // Don't leak credentials or the original virtual host to another origin.
          current-headers.remove "Host"
          sensitive-headers_.do: current-headers.remove it
        if to-get:
          current-method = GET
          current-body = null
          current-content-type = null
          strip-body-headers_ current-headers
        current-uri = next-uri
    unreachable

  static strip-body-headers_ headers/Headers -> none:
    names := []
    headers.do: | name/string _ |
      lower := name.to-ascii-lower
      if lower.starts-with "content-" and not names.contains lower: names.add lower
    names.do: headers.remove it
    headers.remove "Transfer-Encoding"

  /**
  Opens a client WebSocket (`wss://`, or `ws://` if `--allow-http=true`).
  When this method is never called, WebSocket code is removed by Toit's `-O2` tree-shaker.
  */
  web-socket
      --uri/string
      --headers/Headers?=null
      --max-message-size/int=WebSocket.DEFAULT-MAX-MESSAGE-SIZE -> WebSocket:
    request-mutex_.do:
      if closed_: throw "CLIENT_CLOSED"
      parsed := ParsedUri.parse uri
      if not parsed.is-websocket:
        throw "INVALID_URI: expected wss:// or ws:// URI"
      check-scheme-allowed_ parsed
      abort-active-and-idle-sockets_
      sock := connect-socket_ parsed
      try:
        ws := WebSocket.upgrade sock parsed
            --headers=headers
            --max-header-size=max-header-size_
            --max-message-size=max-message-size
            --read-timeout=read-timeout_
            --write-timeout=write-timeout_
        return ws
      finally: | is-exception _ |
        if is-exception: catch: sock.close
    unreachable

  /** Closes the client, clearing cached TLS resumption tickets and any open socket. */
  close -> none:
    if closed_: return
    closed_ = true
    abort-active-and-idle-sockets_
    ticket-mutex_.do:
      ticket-map_.do: | _ ticket |
        (ticket as tls13.ClientSessionTicket).clear
      ticket-map_.clear
      ticket-keys_.clear
    if owned-network_:
      catch: owned-network_.close
      owned-network_ = null

  drain-for-redirect_ resp/Response -> none:
    drained := 0
    reached-eof := false
    catch:
      with-timeout read-timeout_:
        while chunk := resp.body.read:
          drained += chunk.size
          if drained > MAX-REDIRECT-DRAIN-BYTES_:
            break
        if drained <= MAX-REDIRECT-DRAIN-BYTES_:
          reached-eof = true
    if not reached-eof:
      resp.close

  execute-single_
      method/string
      uri/ParsedUri
      headers/Headers
      body/any
      content-type/string? -> Response:
    abort-active-socket_

    replayable := body == null or body is io.Data
    sock := take-reusable-socket_ uri --strict=(not (replayable and is-idempotent_ method))
    reused := sock != null
    if not sock: sock = connect-socket_ uri

    while true:
      exchange := Exchange_
      can-retry := reused and replayable
      catch --unwind=(: | e _ | not can-retry or exchange.response-started or e == DEADLINE-EXCEEDED-ERROR):
        return perform-on-socket_ sock exchange method uri headers body content-type
      // The reused keep-alive socket failed before any response byte arrived
      // (typically closed by the peer while idle): retry once on a fresh socket.
      catch: sock.close
      reused = false
      sock = connect-socket_ uri
    unreachable

  perform-on-socket_
      sock/tcp.Socket
      exchange/Exchange_
      method/string
      uri/ParsedUri
      headers/Headers
      body/any
      content-type/string? -> Response:
    gen := 0
    state-mutex_.do:
      active-gen_++
      gen = active-gen_
      active-socket_ = sock

    // Aborts this exchange unless its body has already been fully read: a late
    // `Response.close` must not kill a socket that went back to the pool and may
    // already serve a later response.
    abort-cb := ::
      if not exchange.finished:
        exchange.finished = true
        state-mutex_.do:
          if active-gen_ == gen:
            active-gen_++
          if identical active-socket_ sock:
            active-socket_ = null
          if identical idle-socket_ sock:
            idle-socket_ = null
            idle-origin_ = null
        catch: sock.close

    completed := false
    try:
      send-request_ sock method uri headers body content-type

      code/int := 0
      reason/string := ""
      resp-headers/Headers? := null
      keep-alive := false
      with-timeout read-timeout_:
        if not sock.in.try-ensure-buffered 1:
          throw "UNEXPECTED_EOF: peer closed connection before HTTP status line"
        exchange.response-started = true
        status-line := read-crlf-line sock.in --max-len=max-header-size_
        while true:
          if status-line == null:
            throw "UNEXPECTED_EOF: peer closed connection before HTTP status line"
          parsed-status := parse-status-line status-line
          code = parsed-status[0]
          reason = parsed-status[1]
          resp-headers = read-response-headers sock.in
              --max-header-size=max-header-size_
              --initial-bytes=(status-line.size + 2)
          // Consume interim 1xx responses (e.g. 100 Continue).
          if code < 200 and code != 101:
            status-line = read-crlf-line sock.in --max-len=max-header-size_
            continue
          keep-alive = should-keep-alive_ status-line resp-headers
          break

      te-values := resp-headers.values-of_ "Transfer-Encoding"
      cl-values := resp-headers.values-of_ "Content-Length"
      if te-values and cl-values:
        throw "PROTOCOL_ERROR: response contains both Transfer-Encoding and Content-Length"

      is-chunked := false
      if te-values:
        codings := []
        te-values.do: | raw-te |
          (raw-te as string).split ",": | part |
            token := trim-ows part
            if token.is-empty:
              throw "PROTOCOL_ERROR: empty Transfer-Encoding coding"
            codings.add token.to-ascii-lower
        if codings.is-empty:
          throw "PROTOCOL_ERROR: empty Transfer-Encoding header"
        for i := 0; i < codings.size - 1; i++:
          if codings[i] == "chunked":
            throw "PROTOCOL_ERROR: non-final chunked Transfer-Encoding"
        is-chunked = codings.last == "chunked"
        if not is-chunked:
          keep-alive = false

      content-len/int? := null
      if cl-values:
        cl-values.do: | raw-cl |
          (raw-cl as string).split ",": | part |
            digits := trim-ows part
            parsed-len := parse-content-length_ digits
            if content-len != null and parsed-len != content-len:
              throw "PROTOCOL_ERROR: conflicting Content-Length headers"
            content-len = parsed-len

      no-body := method == HEAD or code < 200 or code == 204 or code == 304
      idle-limit-ms := keep-alive ? (parse-keep-alive-limit-ms_ resp-headers) : null

      on-eof := ::
        exchange.finished = true
        reuse := false
        state-mutex_.do:
          if active-gen_ == gen and identical active-socket_ sock:
            active-socket_ = null
            if keep-alive and not closed_:
              idle-socket_ = sock
              idle-origin_ = uri.origin-key
              idle-since-us_ = Time.monotonic-us
              idle-limit-ms_ = idle-limit-ms
              reuse = true
        if not reuse:
          catch: sock.close

      on-eof-close := ::
        exchange.finished = true
        state-mutex_.do:
          if active-gen_ == gen and identical active-socket_ sock:
            active-socket_ = null
        catch: sock.close

      timed-in := TimedBodyReader sock.in read-timeout_ abort-cb
      body-reader/io.Reader := ?
      body-size/int? := null
      if no-body:
        body-reader = EmptyReader --on-complete=on-eof
        body-size = 0
      else if is-chunked:
        body-reader = ChunkedReader timed-in --max-trailer-size=max-header-size_ --on-complete=on-eof
      else if content-len != null:
        body-reader = FixedLengthReader timed-in content-len --on-complete=on-eof
        body-size = content-len
      else:
        // EOF-delimited response cannot safely keep socket alive; HTTPS requires TLS close_notify.
        body-reader = UntilEofReader timed-in
            --on-complete=on-eof-close
            --verify-clean-eof=(::
              if sock is tls13.Socket and not (sock as tls13.Socket).received-close-notify:
                throw "UNEXPECTED_EOF: HTTPS EOF-delimited body truncated without TLS close_notify"
            )

      completed = true
      return Response
          --status-code=code
          --status-message=reason
          --headers=resp-headers
          --body=body-reader
          --abort-callback=abort-cb
          --read-timeout=read-timeout_
          --content-length=body-size
    finally:
      if not completed:
        abort-cb.call
    unreachable

  /** Writes $data to $sock, bounded by the per-write timeout. */
  write_ sock/tcp.Socket data/io.Data -> none:
    with-timeout write-timeout_:
      sock.out.write data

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
      hdr-buf.write "User-Agent: $constants.USER-AGENT\r\n"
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
    write_ sock hdr-buf.bytes
    if has-data and data-size > 0:
      data := body as io.Data
      if data-size <= CORK-BODY-THRESHOLD_:
        write_ sock data
        sock.no-delay = true
      else:
        sock.no-delay = true
        // Write in slices so --write-timeout bounds the time without progress,
        // not the duration of the whole upload.
        pos := 0
        while pos < data-size:
          end := min data-size (pos + WRITE-SLICE-SIZE_)
          with-timeout write-timeout_:
            sock.out.write data pos end
          pos = end
    else:
      sock.no-delay = true

    if is-stream:
      reader := body as io.Reader
      while chunk := reader.read:
        if chunk.size > 0:
          with-timeout write-timeout_:
            sock.no-delay = false
            sock.out.write "$(chunk.size.to-string --radix=16)\r\n"
            sock.out.write chunk
            sock.out.write "\r\n"
            sock.no-delay = true
      write_ sock "0\r\n\r\n"

  connect-socket_ uri/ParsedUri -> tcp.Socket:
    raw/tcp.Socket? := null
    completed := false
    try:
      with-timeout connect-timeout_:
        raw = network_.tcp-connect uri.host uri.port
        if not uri.is-tls:
          completed = true
          return raw
        cache-key := "$uri.host:$uri.port"
        popped-ticket := enable-resumption_ ? (take-ticket_ cache-key) : null
        try:
          cfg := build-tls-config_ uri --cached-ticket=popped-ticket --cache-key=cache-key
          tls-sock := tls13.Socket.client raw --server-name=uri.host --config=cfg
          tls-sock.handshake
          completed = true
          return tls-sock
        finally:
          if popped-ticket: popped-ticket.clear
      unreachable
    finally:
      if not completed and raw:
        catch: raw.close

  build-tls-config_
      uri/ParsedUri
      --cached-ticket/tls13.ClientSessionTicket?=null
      --cache-key/string="$uri.host:$uri.port" -> tls13.ClientConfig:
    on-ticket := enable-resumption_
        ? (:: | ticket/tls13.ClientSessionTicket | store-ticket_ cache-key ticket)
        : (base-tls-config_ ? base-tls-config_.on-session-ticket : null)

    if base-tls-config_:
      alpn := base-tls-config_.alpn-protocols.is-empty
          ? ["http/1.1"]
          : base-tls-config_.alpn-protocols
      return tls13.ClientConfig
          --cipher-suites=base-tls-config_.cipher-suites
          --preferred-groups=base-tls-config_.preferred-groups
          --signature-algorithms=base-tls-config_.signature-algorithms
          --alpn-protocols=(uri.is-websocket ? ["http/1.1"] : alpn)
          --trust-roots=base-tls-config_.trust-roots
          --spki-pins=base-tls-config_.spki-pins
          --handshake-timeout=base-tls-config_.handshake-timeout
          --record-size-limit=base-tls-config_.record-size-limit
          --max-certificate-chain-size=base-tls-config_.max-certificate-chain-size
          --session-ticket=(cached-ticket or base-tls-config_.session-ticket)
          --on-session-ticket=on-ticket
          --verify-time=base-tls-config_.verify-time
          --allow-unsynced-clock=base-tls-config_.allow-unsynced-clock
          --verify-hostname=base-tls-config_.verify-hostname
          --require-close-notify=base-tls-config_.require-close-notify

    return tls13.ClientConfig
        --alpn-protocols=["http/1.1"]
        --trust-roots=trust-roots_
        --spki-pins=spki-pins_
        --session-ticket=cached-ticket
        --on-session-ticket=on-ticket
        --allow-unsynced-clock=allow-unsynced-clock_

  take-ticket_ key/string -> tls13.ClientSessionTicket?:
    ticket-mutex_.do:
      t := ticket-map_.get key
      if not t: return null
      ticket-map_.remove key
      ticket-keys_.remove key
      return t as tls13.ClientSessionTicket
    return null

  store-ticket_ key/string ticket/tls13.ClientSessionTicket -> none:
    if closed_:
      ticket.clear
      return
    ticket-mutex_.do:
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

  /**
  Takes the idle keep-alive socket if it belongs to $uri's origin and is not too old.
  With $strict (non-idempotent or non-replayable requests) an idle socket is
    also dropped after $DEFAULT-IDLE-REUSE-LIMIT when the server did not
    announce its keep-alive timeout.
  */
  take-reusable-socket_ uri/ParsedUri --strict/bool -> tcp.Socket?:
    sock/tcp.Socket? := null
    origin/string? := null
    since-us := 0
    limit-ms/int? := null
    state-mutex_.do:
      sock = idle-socket_
      idle-socket_ = null
      origin = idle-origin_
      idle-origin_ = null
      since-us = idle-since-us_
      limit-ms = idle-limit-ms_
    if not sock: return null
    if not limit-ms and strict: limit-ms = DEFAULT-IDLE-REUSE-LIMIT.in-ms
    idle-ms := (Time.monotonic-us - since-us) / 1000
    if origin != uri.origin-key or (limit-ms and idle-ms >= limit-ms):
      catch: sock.close
      return null
    return sock

  /**
  Parses `Keep-Alive: timeout=N` into a reuse limit in milliseconds (N seconds
    minus a safety margin), or `null` if absent or malformed.
  */
  static parse-keep-alive-limit-ms_ headers/Headers -> int?:
    values := headers.values-of_ "Keep-Alive"
    if not values: return null
    values.do: | raw/string |
      raw.split ",": | part |
        param := trim-ows part
        eq := param.index-of "="
        if eq > 0 and (trim-ows param[..eq]).to-ascii-lower == "timeout":
          digits := trim-ows param[eq + 1..]
          if digits.size > 0 and digits.size <= 6:
            all-digits := true
            digits.do: | c |
              if c < '0' or c > '9': all-digits = false
            if all-digits:
              seconds := min (int.parse digits) MAX-KEEP-ALIVE-TIMEOUT-S_
              return max 0 (seconds * 1000 - KEEP-ALIVE-MARGIN-MS_)
    return null

  abort-active-socket_ -> none:
    s/tcp.Socket? := null
    state-mutex_.do:
      active-gen_++
      s = active-socket_
      active-socket_ = null
    if s: catch: s.close

  abort-active-and-idle-sockets_ -> none:
    s1/tcp.Socket? := null
    s2/tcp.Socket? := null
    state-mutex_.do:
      active-gen_++
      s1 = active-socket_
      active-socket_ = null
      s2 = idle-socket_
      idle-socket_ = null
      idle-origin_ = null
    if s1: catch: s1.close
    if s2 and not identical s2 s1: catch: s2.close

  static parse-content-length_ s/string -> int:
    if s.is-empty or s.size > 18:
      throw "PROTOCOL_ERROR: invalid Content-Length '$s'"
    s.do: | c |
      if c < '0' or c > '9':
        throw "PROTOCOL_ERROR: invalid Content-Length '$s'"
    return int.parse s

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

/** Per-request state shared between the response body readers and the abort callback. */
class Exchange_:
  /** Whether the body was read to the end (or the exchange was aborted). */
  finished/bool := false
  /** Whether at least one byte of the response status line was received. */
  response-started/bool := false
