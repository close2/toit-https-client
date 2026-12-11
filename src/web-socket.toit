// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import crypto
import crypto.sha1 show sha1
import encoding.base64
import io
import io show BIG-ENDIAN
import monitor
import net.tcp

import .body-readers show parse-status-line read-crlf-line read-response-headers
import .constants as constants
import .headers show Headers trim-ows
import .uri show ParsedUri

/**
RFC 6455 client WebSocket (`wss://` over `tls13`, or `ws://` when permitted).

Isolated in this module so Toit's `-O2` tree-shaker removes it completely
from applications that only perform HTTPS REST requests.

# Closing
$receive returns `null` once the peer's close frame has been received (see
  $close-code and $close-reason). If the connection ends without a close frame
  (TCP EOF, or a TLS connection without close frame), $receive throws
  `"WEBSOCKET_ABNORMAL_CLOSURE"` and $close-code is 1006, so a truncated stream
  cannot be mistaken for a clean close.

$close sends a close frame and then waits (bounded by `--timeout`) for the
  server's close frame before closing the socket.

# Extensions and subprotocols
No extensions are supported: a user-supplied `Sec-WebSocket-Extensions` header
  is not sent and a server response selecting any extension is rejected. A
  subprotocol selected by the server must be one of those requested via a
  `Sec-WebSocket-Protocol` header; it is available as $protocol.
*/
class WebSocket:
  static WS-GUID_ ::= "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
  static DEFAULT-MAX-MESSAGE-SIZE ::= constants.DEFAULT-MAX-MESSAGE-SIZE
  /** Default time $close waits for the server's close frame. */
  static DEFAULT-CLOSE-TIMEOUT ::= Duration --s=1

  /** Close code reported when the peer's close frame carried no status code. */
  static CLOSE-NO-STATUS ::= 1005
  /** Close code reported when the connection ended without a close frame. */
  static CLOSE-ABNORMAL ::= 1006

  static OP-CONTINUATION_ ::= 0x0
  static OP-TEXT_         ::= 0x1
  static OP-BINARY_       ::= 0x2
  static OP-CLOSE_        ::= 0x8
  static OP-PING_         ::= 0x9
  static OP-PONG_         ::= 0xa

  static MAX-CONTROL-PAYLOAD_ ::= 125
  static MAX-CLOSE-REASON-BYTES_ ::= 123
  static MASK-CHUNK-SIZE_ ::= 512

  socket_/tcp.Socket
  max-message-size_/int
  write-timeout_/Duration?
  write-mutex_/monitor.Mutex := monitor.Mutex
  scratch_/ByteArray? := null
  closed_/bool := false
  close-sent_/bool := false
  close-received_/bool := false
  receivers_/int := 0
  peer-closed_/monitor.Latch := monitor.Latch
  close-code_/int? := null
  close-reason_/string? := null

  /** The subprotocol selected by the server, or `null`. */
  protocol/string?

  constructor.internal_ .socket_ .max-message-size_ --.protocol=null --write-timeout/Duration?=null:
    write-timeout_ = write-timeout

  /**
  The close code sent by the peer (`1005` if its close frame had no code,
    `1006` if the connection ended without a close frame), or `null` while
    no close was observed.
  */
  close-code -> int?: return close-code_

  /** The close reason sent by the peer, or `null`. */
  close-reason -> string?: return close-reason_

  /** Performs the HTTP/1.1 WebSocket upgrade handshake over an already-connected $socket. */
  static upgrade
      socket/tcp.Socket
      uri/ParsedUri
      --headers/Headers?=null
      --max-header-size/int=constants.DEFAULT-MAX-HEADER-SIZE
      --max-message-size/int=DEFAULT-MAX-MESSAGE-SIZE
      --read-timeout/Duration=constants.DEFAULT-READ-TIMEOUT
      --write-timeout/Duration?=null -> WebSocket:
    ws-key := base64.encode (crypto.random --size=16)

    requested-protocols := []
    req := io.Buffer
    req.write "GET $uri.path HTTP/1.1\r\n"
    req.write "Host: $uri.host-header\r\n"
    req.write "Upgrade: websocket\r\n"
    req.write "Connection: Upgrade\r\n"
    req.write "Sec-WebSocket-Key: $ws-key\r\n"
    req.write "Sec-WebSocket-Version: 13\r\n"
    if headers:
      headers.do: | name/string value/string |
        lower := name.to-ascii-lower
        if lower == "sec-websocket-protocol":
          value.split ",": | p |
            token := trim-ows p
            if not token.is-empty: requested-protocols.add token
        if lower != "host" and lower != "upgrade" and lower != "connection" and
            lower != "sec-websocket-key" and lower != "sec-websocket-version" and
            lower != "sec-websocket-extensions":
          req.write "$name: $value\r\n"
    req.write "\r\n"

    selected/string? := null
    with-timeout read-timeout:
      socket.no-delay = false
      socket.out.write req.bytes
      socket.no-delay = true

      status-line := read-crlf-line socket.in --max-len=max-header-size
      if status-line == null or not status-line.starts-with "HTTP/1.1 ":
        throw "WEBSOCKET_UPGRADE_FAILED: invalid status line"
      code := (parse-status-line status-line)[0]
      resp-headers := read-response-headers socket.in --max-header-size=max-header-size --initial-bytes=(status-line.size + 2)
      if code != 101:
        throw "WEBSOCKET_UPGRADE_FAILED: expected HTTP 101, got $code"

      upgrade-hdr := resp-headers.single "Upgrade"
      conn-hdr := resp-headers.single "Connection"
      accept-hdr := resp-headers.single "Sec-WebSocket-Accept"
      if not upgrade-hdr or upgrade-hdr.to-ascii-lower != "websocket":
        throw "WEBSOCKET_UPGRADE_FAILED: missing Upgrade: websocket"
      if not conn-hdr or not (conn-hdr.to-ascii-lower.contains "upgrade"):
        throw "WEBSOCKET_UPGRADE_FAILED: missing Connection: Upgrade"
      expected-accept := base64.encode (sha1 "$ws-key$WS-GUID_")
      if accept-hdr != expected-accept:
        throw "WEBSOCKET_UPGRADE_FAILED: invalid Sec-WebSocket-Accept"
      if resp-headers.values-of_ "Sec-WebSocket-Extensions":
        throw "WEBSOCKET_UPGRADE_FAILED: server selected an unrequested extension"
      protocols := resp-headers.values-of_ "Sec-WebSocket-Protocol"
      if protocols:
        if protocols.size != 1:
          throw "WEBSOCKET_UPGRADE_FAILED: multiple Sec-WebSocket-Protocol headers"
        selected = trim-ows (protocols[0] as string)
        if not requested-protocols.contains selected:
          throw "WEBSOCKET_UPGRADE_FAILED: server selected an unrequested subprotocol '$selected'"

    return WebSocket.internal_ socket max-message-size --protocol=selected --write-timeout=write-timeout

  /** Sends a UTF-8 text WebSocket frame. */
  send-text text/string -> none:
    send-frame_ OP-TEXT_ text

  /** Sends a binary WebSocket frame. */
  send-bytes data/io.Data -> none:
    send-frame_ OP-BINARY_ data

  /** Sends a WebSocket `PING` control frame with optional $data (`<= 125` bytes). */
  ping data/io.Data=#[] -> none:
    if data.byte-size > MAX-CONTROL-PAYLOAD_:
      throw "INVALID_ARGUMENT: WebSocket control payload exceeds 125 bytes"
    send-frame_ OP-PING_ data

  /**
  Receives the next application message (`string` for text, `ByteArray` for binary),
    automatically responding to `PING` frames.

  Returns `null` when the peer closed the connection with a close frame.
  Throws `"WEBSOCKET_ABNORMAL_CLOSURE"` if the connection ended without one.
  */
  receive -> any:
    if closed_ or close-received_: return null
    receivers_++
    try:
      return receive_
    finally:
      receivers_--
    unreachable

  receive_ -> any:
    frag-opcode := -1
    frag-buf/io.Buffer? := null

    while true:
      if not socket_.in.try-ensure-buffered 1:
        return handle-eof_
      b0 := socket_.in.read-byte
      b1 := socket_.in.read-byte

      fin := (b0 & 0x80) != 0
      rsv := b0 & 0x70
      opcode := b0 & 0x0f
      if rsv != 0:
        fail_ 1002 "WEBSOCKET_PROTOCOL_ERROR: non-zero RSV bits"
      if (b1 & 0x80) != 0:
        fail_ 1002 "WEBSOCKET_PROTOCOL_ERROR: server frame must not be masked"

      len7 := b1 & 0x7f
      payload-len := len7
      if len7 == 126:
        payload-len = socket_.in.big-endian.read-uint16
        if payload-len < 126:
          fail_ 1002 "WEBSOCKET_PROTOCOL_ERROR: non-minimal 16-bit frame length"
      else if len7 == 127:
        payload-len = socket_.in.big-endian.read-int64
        if payload-len < 0 or payload-len <= 0xffff:
          fail_ 1002 "WEBSOCKET_PROTOCOL_ERROR: invalid 64-bit frame length"

      is-control := (opcode & 0x08) != 0
      if is-control:
        if not fin or payload-len > MAX-CONTROL-PAYLOAD_:
          fail_ 1002 "WEBSOCKET_PROTOCOL_ERROR: invalid control frame"
        payload := payload-len == 0 ? #[] : (socket_.in.read-bytes payload-len)
        if opcode == OP-PING_:
          if not close-sent_ and not closed_:
            catch: send-frame_ OP-PONG_ payload
          continue
        if opcode == OP-PONG_:
          continue
        if opcode == OP-CLOSE_:
          handle-close-frame_ payload
          return null
        fail_ 1002 "WEBSOCKET_PROTOCOL_ERROR: unsupported control opcode $opcode"

      if payload-len < 0 or payload-len > max-message-size_:
        fail_ 1009 "WEBSOCKET_MESSAGE_TOO_LARGE: frame length $payload-len exceeds $max-message-size_"

      payload := payload-len == 0 ? #[] : (socket_.in.read-bytes payload-len)
      if opcode == OP-CONTINUATION_:
        if frag-opcode < 0 or not frag-buf:
          fail_ 1002 "WEBSOCKET_PROTOCOL_ERROR: unexpected continuation frame"
        if frag-buf.size + payload.size > max-message-size_:
          fail_ 1009 "WEBSOCKET_MESSAGE_TOO_LARGE"
        frag-buf.write payload
        if fin:
          bytes := frag-buf.bytes
          op := frag-opcode
          return op == OP-TEXT_ ? (decode-utf8_ bytes) : bytes
      else if opcode == OP-TEXT_ or opcode == OP-BINARY_:
        if frag-opcode >= 0:
          fail_ 1002 "WEBSOCKET_PROTOCOL_ERROR: interleaved data frame"
        if fin:
          return opcode == OP-TEXT_ ? (decode-utf8_ payload) : payload
        frag-opcode = opcode
        frag-buf = io.Buffer
        frag-buf.write payload
      else:
        fail_ 1002 "WEBSOCKET_PROTOCOL_ERROR: unknown opcode $opcode"

  handle-close-frame_ payload/ByteArray -> none:
    if payload.size == 1:
      fail_ 1002 "WEBSOCKET_PROTOCOL_ERROR: 1-byte close payload"
    code := CLOSE-NO-STATUS
    reason := ""
    if payload.size >= 2:
      code = BIG-ENDIAN.uint16 payload 0
      if not is-valid-wire-close-code_ code:
        fail_ 1002 "WEBSOCKET_PROTOCOL_ERROR: invalid close code $code"
      reason = decode-utf8_ payload[2..]
    close-code_ = code
    close-reason_ = reason
    close-received_ = true
    signal-peer-closed_
    if not close-sent_:
      // Echo the peer's close (RFC 6455 5.5.1).
      send-close_ (code == CLOSE-NO-STATUS ? 1000 : code) ""
    shutdown_

  handle-eof_ -> any:
    close-received_ = true
    if close-code_ == null: close-code_ = CLOSE-ABNORMAL
    signal-peer-closed_
    if close-sent_:
      // We initiated the close; the server may just drop the connection.
      shutdown_
      return null
    shutdown_
    throw "WEBSOCKET_ABNORMAL_CLOSURE: connection closed without close frame ($CLOSE-ABNORMAL)"

  /**
  Closes the WebSocket with RFC 6455 status $code and optional $reason.

  The reason is truncated to 123 bytes at a UTF-8 character boundary. After
    sending the close frame this waits up to $timeout for the server's close
    frame (data frames received meanwhile are discarded), then closes the socket.
  */
  close --code/int=1000 --reason/string="" --timeout/Duration=DEFAULT-CLOSE-TIMEOUT -> none:
    if not is-valid-wire-close-code_ code:
      throw "INVALID_ARGUMENT: invalid WebSocket close code $code"
    if closed_: return
    if not close-sent_:
      send-close_ code reason
    if not close-received_ and not closed_:
      catch:
        with-timeout timeout:
          if receivers_ > 0:
            // Another task is reading; it will see the close frame.
            peer-closed_.get
          else:
            while not close-received_ and not closed_:
              receive_
    shutdown_

  send-close_ code/int reason/string -> none:
    close-sent_ = true
    take := min reason.size MAX-CLOSE-REASON-BYTES_
    if take < reason.size:
      // Don't split a UTF-8 sequence: back up to the start of the cut character.
      while take > 0 and ((reason.at --raw take) & 0xc0) == 0x80:
        take--
    payload := ByteArray 2 + take
    BIG-ENDIAN.put-uint16 payload 0 code
    if take > 0: reason.write-to-byte-array payload 0 take --at=2
    catch: send-frame_ OP-CLOSE_ payload

  fail_ code/int msg/string -> none:
    if not close-sent_ and not closed_:
      send-close_ code ""
    shutdown_
    throw msg

  shutdown_ -> none:
    signal-peer-closed_
    if closed_: return
    closed_ = true
    catch: socket_.close

  signal-peer-closed_ -> none:
    if not peer-closed_.has-value: peer-closed_.set true

  decode-utf8_ bytes/ByteArray -> string:
    res/string? := null
    err := catch:
      res = bytes.to-string
    if err or res == null:
      fail_ 1007 "WEBSOCKET_INVALID_UTF8: invalid UTF-8 in text frame"
    return res

  static is-valid-wire-close-code_ code/int -> bool:
    if code >= 1000 and code <= 1003: return true
    if code >= 1007 and code <= 1014: return true
    if code >= 3000 and code <= 4999: return true
    return false

  write-out_ data/io.Data -> none:
    if write-timeout_:
      with-timeout write-timeout_: socket_.out.write data
    else:
      socket_.out.write data

  /** Sends one masked frame, masking through a fixed 512-byte scratch buffer. */
  send-frame_ opcode/int data/io.Data -> none:
    if closed_ or (close-sent_ and opcode != OP-CLOSE_): throw "WEBSOCKET_CLOSED"
    len := data.byte-size
    mask := crypto.random --size=4
    hdr-size := 2 + (len <= 125 ? 0 : (len <= 0xffff ? 2 : 8)) + 4
    header := ByteArray hdr-size
    header[0] = 0x80 | opcode
    pos := 2
    if len <= 125:
      header[1] = 0x80 | len
    else if len <= 0xffff:
      header[1] = 0x80 | 126
      BIG-ENDIAN.put-uint16 header 2 len
      pos = 4
    else:
      header[1] = 0x80 | 127
      BIG-ENDIAN.put-int64 header 2 len
      pos = 10
    header.replace pos mask

    write-mutex_.do:
      if closed_: throw "WEBSOCKET_CLOSED"
      if not scratch_: scratch_ = ByteArray MASK-CHUNK-SIZE_
      scratch := scratch_
      ok := false
      try:
        socket_.no-delay = false
        write-out_ header
        offset := 0
        while offset < len:
          n := min MASK-CHUNK-SIZE_ (len - offset)
          data.write-to-byte-array scratch offset (offset + n) --at=0
          n.repeat:
            scratch[it] ^= mask[(offset + it) & 3]
          write-out_ scratch[..n]
          offset += n
        socket_.no-delay = true
        ok = true
      finally:
        if not ok:
          // A partially written frame corrupts the stream.
          closed_ = true
          catch: socket_.close
