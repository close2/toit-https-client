// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import encoding.json as json-codec
import io

import .constants as constants
import .headers show Headers

/**
HTTP/1.1 response returned by `Client` request methods.

Reading the body to the end (via $read-all, $read-string, $json, $drain or
  `body.read` until `null`) returns a keep-alive connection to the client's
  pool. Calling $close afterwards is a cheap no-op, so the usual
  `try: ... finally: resp.close` pattern is safe and keeps the connection alive.
*/
class Response:
  /**
  Default cap (`32 KB`) when buffering the response body into memory via
    $read-all, $read-string or $json.
  */
  static DEFAULT-MAX-BODY-SIZE ::= constants.DEFAULT-MAX-BODY-SIZE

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
  content-length_/int? := null

  constructor
      --.status-code
      --.status-message
      --.headers
      --.body
      --abort-callback/Lambda?=null
      --read-timeout/Duration?=null
      --content-length/int?=null:
    abort-cb_ = abort-callback
    read-timeout_ = read-timeout
    content-length_ = content-length

  /**
  Buffers and returns the entire response body up to $max-size bytes.
  Throws `"RESPONSE_TOO_LARGE"` if the server sends (or announces via
    `Content-Length`) more than $max-size bytes.

  When the response has a `Content-Length` the result buffer is allocated once
    with the exact size; otherwise received chunks are concatenated once at the end.
  */
  read-all --max-size/int=DEFAULT-MAX-BODY-SIZE -> ByteArray:
    return with-read-timeout_: read-all_ max-size

  read-all_ max-size/int -> ByteArray:
    if content-length_ != null:
      if content-length_ > max-size:
        close
        throw "RESPONSE_TOO_LARGE: body exceeds $max-size bytes"
      result := ByteArray content-length_
      pos := 0
      while chunk := body.read:
        if pos + chunk.size > content-length_:
          close
          throw "RESPONSE_TOO_LARGE: body exceeds Content-Length"
        result.replace pos chunk
        pos += chunk.size
      if pos != content-length_:
        throw "UNEXPECTED_EOF: truncated response body"
      return result

    chunks := []
    total := 0
    while chunk := body.read:
      if total + chunk.size > max-size:
        close
        throw "RESPONSE_TOO_LARGE: body exceeds $max-size bytes"
      if chunk.size > 0:
        chunks.add chunk
        total += chunk.size
    if chunks.is-empty: return #[]
    if chunks.size == 1: return chunks[0]
    result := ByteArray total
    pos := 0
    chunks.size.repeat:
      c := chunks[it] as ByteArray
      chunks[it] = null  // Allow early GC.
      result.replace pos c
      pos += c.size
    return result

  /** Buffers and decodes the response body as UTF-8 text (up to $max-size bytes). */
  read-string --max-size/int=DEFAULT-MAX-BODY-SIZE -> string:
    return (read-all --max-size=max-size).to-string

  /**
  Decodes the response body as JSON (up to $max-size bytes).

  The body is decoded incrementally from a size-limited stream instead of being
    buffered into a single `ByteArray` first. Trailing non-whitespace is rejected.
  */
  json --max-size/int=DEFAULT-MAX-BODY-SIZE -> any:
    return with-read-timeout_:
      if content-length_ != null and content-length_ > max-size:
        close
        throw "RESPONSE_TOO_LARGE: body exceeds $max-size bytes"
      limited := SizeLimitedReader_ body max-size --on-overflow=:: close
      result := json-codec.decode-stream limited
      // Consume the rest so the connection can be reused; only whitespace is allowed.
      while chunk := limited.read:
        chunk.do: | b |
          if b != ' ' and b != '\t' and b != '\r' and b != '\n':
            throw "INVALID_JSON: trailing data after JSON value"
      result

  /** Drains and discards any remaining body bytes so keep-alive connections can be reused. */
  drain -> none:
    body.drain

  /**
  Closes the response.

  If the body has not been read to the end, the underlying connection is closed
    (it cannot be reused). If the body was fully consumed, this is a no-op and the
    connection stays in the client's keep-alive pool.
  */
  close -> none:
    if abort-cb_:
      cb := abort-cb_
      abort-cb_ = null
      cb.call

  with-read-timeout_ [block] -> any:
    if not read-timeout_: return block.call
    try:
      return with-timeout read-timeout_: block.call
    finally: | is-exception _ |
      if is-exception: close
    unreachable

/**
Reader wrapper that throws `"RESPONSE_TOO_LARGE"` once more than the given maximum number of bytes
  have been read from the wrapped reader.
*/
class SizeLimitedReader_ extends io.Reader:
  raw_/io.Reader
  max-size_/int
  remaining_/int := 0
  on-overflow_/Lambda?

  constructor .raw_ .max-size_ --on-overflow/Lambda?=null:
    remaining_ = max-size_
    on-overflow_ = on-overflow

  read_ -> ByteArray?:
    chunk := raw_.read
    if not chunk: return null
    remaining_ -= chunk.size
    if remaining_ < 0:
      if on-overflow_: on-overflow_.call
      throw "RESPONSE_TOO_LARGE: body exceeds $max-size_ bytes"
    return chunk
