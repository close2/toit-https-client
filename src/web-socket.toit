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

import .body-readers show read-crlf-line read-response-headers
import .headers show Headers
import .uri show ParsedUri

/**
RFC 6455 client WebSocket (`wss://` over `tls13`, or `ws://` when permitted).

Isolated in this module so Toit's `-O2` tree-shaker removes it completely
from applications that only perform HTTPS REST requests.
*/
class WebSocket:
  static WS-GUID_ ::= "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
  static DEFAULT-MAX-MESSAGE-SIZE ::= 65_536

  static OP-CONTINUATION_ ::= 0x0
  static OP-TEXT_         ::= 0x1
  static OP-BINARY_       ::= 0x2
  static OP-CLOSE_        ::= 0x8
  static OP-PING_         ::= 0x9
  static OP-PONG_         ::= 0xa

  socket_/tcp.Socket
  max-message-size_/int
  write-mutex_/monitor.Mutex := monitor.Mutex
  closed_/bool := false
  close-sent_/bool := false

  constructor.internal_ .socket_ .max-message-size_:

  /** Performs the HTTP/1.1 WebSocket upgrade handshake over an already-connected $socket. */
  static upgrade
      socket/tcp.Socket
      uri/ParsedUri
      --headers/Headers?=null
      --max-header-size/int=8192
      --max-message-size/int=DEFAULT-MAX-MESSAGE-SIZE
      --read-timeout/Duration=(Duration --s=30) -> WebSocket:
    ws-key := base64.encode (crypto.random --size=16)

    req := io.Buffer
    req.write "GET $uri.path HTTP/1.1\r\n"
    req.write "Host: $uri.host-header\r\n"
    req.write "Upgrade: websocket\r\n"
    req.write "Connection: Upgrade\r\n"
    req.write "Sec-WebSocket-Key: $ws-key\r\n"
    req.write "Sec-WebSocket-Version: 13\r\n"
    if headers:
      headers.do: | name value |
        lower := name.to-ascii-lower
        if lower != "host" and lower != "upgrade" and lower != "connection" and
            lower != "sec-websocket-key" and lower != "sec-websocket-version":
          req.write "$name: $value\r\n"
    req.write "\r\n"

    with-timeout read-timeout:
      socket.no-delay = false
      socket.out.write req.bytes
      socket.no-delay = true

      status-line := read-crlf-line socket.in --max-len=max-header-size
      if status-line == null or not status-line.starts-with "HTTP/1.1 ":
        throw "WEBSOCKET_UPGRADE_FAILED: invalid status line"
      rest := status-line[9..]
      sp := rest.index-of " "
      code-str := sp >= 0 ? rest[..sp] : rest
      code := int.parse code-str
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

    return WebSocket.internal_ socket max-message-size

  /** Sends a UTF-8 text WebSocket frame. */
  send-text text/string -> none:
    send-frame_ OP-TEXT_ text.to-byte-array

  /** Sends a binary WebSocket frame. */
  send-bytes data/io.Data -> none:
    send-frame_ OP-BINARY_ data

  /** Sends a WebSocket `PING` control frame with optional $data (`<= 125` bytes). */
  ping data/io.Data=#[] -> none:
    if data.byte-size > 125:
      throw "INVALID_ARGUMENT: WebSocket control payload exceeds 125 bytes"
    send-frame_ OP-PING_ data

  /**
  Receives the next application message (`string` for text, `ByteArray` for binary),
  automatically responding to `PING` frames. Returns `null` when closed cleanly.
  */
  receive -> any:
    if closed_: return null
    frag-opcode := -1
    frag-buf/io.Buffer? := null

    while true:
      if not socket_.in.try-ensure-buffered 1:
        closed_ = true
        return null
      b0 := socket_.in.read-byte
      b1 := socket_.in.read-byte

      fin := (b0 & 0x80) != 0
      rsv := b0 & 0x70
      opcode := b0 & 0x0f
      if rsv != 0:
        close --code=1002
        throw "WEBSOCKET_PROTOCOL_ERROR: non-zero RSV bits"
      if (b1 & 0x80) != 0:
        close --code=1002
        throw "WEBSOCKET_PROTOCOL_ERROR: server frame must not be masked"

      len7 := b1 & 0x7f
      payload-len := len7
      if len7 == 126:
        payload-len = socket_.in.big-endian.read-uint16
        if payload-len < 126:
          close-with-protocol-error_ 1002 "WEBSOCKET_PROTOCOL_ERROR: non-minimal 16-bit frame length"
      else if len7 == 127:
        payload-len = socket_.in.big-endian.read-int64
        if payload-len < 0 or payload-len <= 0xffff:
          close-with-protocol-error_ 1002 "WEBSOCKET_PROTOCOL_ERROR: invalid 64-bit frame length"

      is-control := (opcode & 0x08) != 0
      if is-control:
        if not fin or payload-len > 125:
          close-with-protocol-error_ 1002 "WEBSOCKET_PROTOCOL_ERROR: invalid control frame"
        payload := payload-len == 0 ? #[] : (socket_.in.read-bytes payload-len)
        if opcode == OP-PING_:
          if not closed_:
            catch: send-frame_ OP-PONG_ payload
          continue
        if opcode == OP-PONG_:
          continue
        if opcode == OP-CLOSE_:
          if payload.size == 1:
            close-with-protocol-error_ 1002 "WEBSOCKET_PROTOCOL_ERROR: 1-byte close payload"
          echo-code := 1000
          if payload.size >= 2:
            echo-code = BIG-ENDIAN.uint16 payload 0
            if not is-valid-wire-close-code_ echo-code:
              close-with-protocol-error_ 1002 "WEBSOCKET_PROTOCOL_ERROR: invalid close code $echo-code"
            decode-utf8_ payload[2..]
          close --code=echo-code
          return null
        close-with-protocol-error_ 1002 "WEBSOCKET_PROTOCOL_ERROR: unsupported control opcode $opcode"

      if payload-len < 0 or payload-len > max-message-size_:
        close-with-protocol-error_ 1009 "WEBSOCKET_MESSAGE_TOO_LARGE: frame length $payload-len exceeds $max-message-size_"

      payload := payload-len == 0 ? #[] : (socket_.in.read-bytes payload-len)
      if opcode == OP-CONTINUATION_:
        if frag-opcode < 0 or not frag-buf:
          close-with-protocol-error_ 1002 "WEBSOCKET_PROTOCOL_ERROR: unexpected continuation frame"
        if frag-buf.size + payload.size > max-message-size_:
          close-with-protocol-error_ 1009 "WEBSOCKET_MESSAGE_TOO_LARGE"
        frag-buf.write payload
        if fin:
          bytes := frag-buf.bytes
          op := frag-opcode
          return op == OP-TEXT_ ? (decode-utf8_ bytes) : bytes
      else if opcode == OP-TEXT_ or opcode == OP-BINARY_:
        if frag-opcode >= 0:
          close-with-protocol-error_ 1002 "WEBSOCKET_PROTOCOL_ERROR: interleaved data frame"
        if fin:
          return opcode == OP-TEXT_ ? (decode-utf8_ payload) : payload
        frag-opcode = opcode
        frag-buf = io.Buffer
        frag-buf.write payload
      else:
        close-with-protocol-error_ 1002 "WEBSOCKET_PROTOCOL_ERROR: unknown opcode $opcode"

  /** Closes the WebSocket cleanly with RFC 6455 status $code and optional $reason. */
  close --code/int=1000 --reason/string="" -> none:
    if not is-valid-wire-close-code_ code:
      throw "INVALID_ARGUMENT: invalid WebSocket close code $code"
    if closed_: return
    if not close-sent_:
      close-sent_ = true
      reason-bytes := reason.to-byte-array
      take := min reason-bytes.size 123
      payload := ByteArray (2 + take)
      BIG-ENDIAN.put-uint16 payload 0 code
      payload.replace 2 reason-bytes[..take]
      catch: send-frame_ OP-CLOSE_ payload
    closed_ = true
    catch: socket_.close

  close-with-protocol-error_ code/int msg/string -> none:
    close --code=code
    throw msg

  decode-utf8_ bytes/ByteArray -> string:
    res/string? := null
    err := catch:
      res = bytes.to-string
    if err or res == null:
      close --code=1007
      throw "WEBSOCKET_INVALID_UTF8: invalid UTF-8 in text frame"
    return res

  static is-valid-wire-close-code_ code/int -> bool:
    if code >= 1000 and code <= 1003: return true
    if code >= 1007 and code <= 1011: return true
    if code >= 3000 and code <= 4999: return true
    return false

  send-frame_ opcode/int data/io.Data -> none:
    if closed_: throw "WEBSOCKET_CLOSED"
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

    masked := ByteArray len
    data.write-to-byte-array masked 0 len --at=0
    len.repeat:
      masked[it] ^= mask[it & 3]

    write-mutex_.do:
      if closed_: throw "WEBSOCKET_CLOSED"
      socket_.no-delay = false
      socket_.out.write header
      if len > 0: socket_.out.write masked
      socket_.no-delay = true
