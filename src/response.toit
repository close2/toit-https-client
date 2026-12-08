// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import encoding.json as json-codec
import io

import .headers show Headers

/**
HTTP/1.1 response returned by `Client` request methods.
*/
class Response:
  /** Default cap (`256 KB`) when buffering the response body into memory via $read-all or $json. */
  static DEFAULT-MAX-BODY-SIZE ::= 262_144

  /** HTTP status code (e.g. `200`, `404`). */
  status-code/int
  /** HTTP reason phrase (e.g. `"OK"`). */
  status-message/string
  /** Parsed response headers. */
  headers/Headers
  /** Streaming response body reader. */
  body/io.Reader
  abort-cb_/Lambda? := null
  read-timeout_/Duration? := null

  constructor
      --.status-code
      --.status-message
      --.headers
      --.body
      --abort-callback/Lambda?=null
      --read-timeout/Duration?=null:
    abort-cb_ = abort-callback
    read-timeout_ = read-timeout

  /**
  Buffers and returns the entire response body up to $max-size bytes.
  Throws `"RESPONSE_TOO_LARGE"` if the server sends more than $max-size bytes.
  */
  read-all --max-size/int=DEFAULT-MAX-BODY-SIZE -> ByteArray:
    buf := io.Buffer
    if read-timeout_:
      try:
        with-timeout read-timeout_:
          read-all-into_ buf max-size
      finally: | is-exception _ |
        if is-exception: close
      return buf.bytes
    read-all-into_ buf max-size
    return buf.bytes

  read-all-into_ buf/io.Buffer max-size/int -> none:
    while chunk := body.read:
      if buf.size + chunk.size > max-size:
        close
        throw "RESPONSE_TOO_LARGE: body exceeds $max-size bytes"
      buf.write chunk

  /** Buffers and decodes the response body as UTF-8 text (up to $max-size bytes). */
  read-string --max-size/int=DEFAULT-MAX-BODY-SIZE -> string:
    return (read-all --max-size=max-size).to-string

  /** Buffers and JSON-decodes the response body (up to $max-size bytes). */
  json --max-size/int=DEFAULT-MAX-BODY-SIZE -> any:
    return json-codec.decode (read-all --max-size=max-size)

  /** Drains and discards any remaining body bytes so keep-alive connections can be reused. */
  drain -> none:
    body.drain

  /** Closes the response without draining, closing the underlying socket if still reading. */
  close -> none:
    if abort-cb_:
      cb := abort-cb_
      abort-cb_ = null
      cb.call
