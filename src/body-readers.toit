// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import io

import .constants show DEFAULT-MAX-HEADER-SIZE
import .headers show Headers is-valid-http-token trim-ows validate-header-value

// Re-exported for backward compatibility; defined in headers.toit.
export trim-ows

/**
Reads one `\r\n`-terminated (or bare `\n`-terminated) ASCII line whose content
  is at most $max-len - 1 bytes.
Returns `null` on clean EOF before any byte of the line is read.
Throws on embedded NUL bytes, bare CRs, truncation and over-long lines.
*/
read-crlf-line reader/io.Reader --max-len/int -> string?:
  if not reader.try-ensure-buffered 1: return null
  // Content (< max-len bytes) + CR + LF.
  limit := max-len + 1
  idx := reader.index-of '\n' --to=limit
  if idx < 0:
    if reader.buffered-size >= limit:
      throw "HEADER_TOO_LARGE: HTTP header line exceeds $max-len bytes"
    throw "UNEXPECTED_EOF: truncated HTTP header line"
  line := reader.read-bytes idx + 1
  end := idx
  if end > 0 and line[end - 1] == '\r': end--
  if end >= max-len:
    throw "HEADER_TOO_LARGE: HTTP header line exceeds $max-len bytes"
  if (line.index-of '\r' --to=end) >= 0:
    throw "PROTOCOL_ERROR: bare CR in HTTP header line"
  if (line.index-of 0x00 --to=end) >= 0:
    throw "PROTOCOL_ERROR: NUL byte in HTTP header line"
  return line.to-string-non-throwing 0 end

/**
Parses an HTTP/1.x status line into `[code/int, reason/string]`.
The status code must be exactly three ASCII digits in the range 100..599.
*/
parse-status-line line/string -> List:
  if not line.starts-with "HTTP/1.":
    throw "PROTOCOL_ERROR: unsupported HTTP status line '$line'"
  sp1 := line.index-of " "
  if sp1 < 0 or line.size < sp1 + 4:
    throw "PROTOCOL_ERROR: malformed HTTP status line"
  code := 0
  for i := sp1 + 1; i < sp1 + 4; i++:
    c := line.at --raw i
    if c < '0' or c > '9':
      throw "PROTOCOL_ERROR: invalid HTTP status code"
    code = code * 10 + (c - '0')
  if code < 100 or code > 599:
    throw "PROTOCOL_ERROR: HTTP status code $code out of range"
  rest := line[sp1 + 4..]
  if not rest.is-empty and not rest.starts-with " ":
    throw "PROTOCOL_ERROR: invalid HTTP status code"
  return [code, rest.trim]

/**
Reads bounded HTTP response headers after the status line into a $Headers map.
*/
read-response-headers reader/io.Reader --max-header-size/int --initial-bytes/int -> Headers:
  total := initial-bytes
  headers := Headers
  while true:
    remaining := max-header-size - total
    if remaining <= 0:
      throw "HEADER_TOO_LARGE: response headers exceed $max-header-size bytes"
    line := read-crlf-line reader --max-len=remaining
    if line == null:
      throw "UNEXPECTED_EOF: truncated HTTP response headers"
    total += line.size + 2
    if line.is-empty:
      return headers
    colon := line.index-of ":"
    if colon <= 0:
      throw "PROTOCOL_ERROR: malformed HTTP header line"
    name := line[..colon]
    if not is-valid-http-token name:
      throw "PROTOCOL_ERROR: invalid HTTP header name '$name'"
    value := trim-ows line[colon + 1..]
    headers.add name value

/**
Body reader that completes immediately with zero bytes.
*/
class EmptyReader extends io.Reader:
  on-complete_/Lambda? := null
  done_/bool := false

  constructor --on-complete/Lambda?=null:
    on-complete_ = on-complete
    notify-done_

  read_ -> ByteArray?:
    notify-done_
    return null

  notify-done_ -> none:
    if done_: return
    done_ = true
    if on-complete_:
      cb := on-complete_
      on-complete_ = null
      cb.call

/**
Streaming HTTP/1.1 fixed `Content-Length` body reader.
*/
class FixedLengthReader extends io.Reader:
  raw-reader_/io.Reader
  remaining_/int := 0
  on-complete_/Lambda? := null
  done_/bool := false

  constructor .raw-reader_ .remaining_ --on-complete/Lambda?=null:
    on-complete_ = on-complete
    if remaining_ == 0:
      notify-done_

  read_ -> ByteArray?:
    if remaining_ <= 0:
      notify-done_
      return null
    chunk := raw-reader_.read --max-size=remaining_
    if not chunk:
      throw "UNEXPECTED_EOF: truncated response body ($remaining_ bytes remaining)"
    remaining_ -= chunk.size
    if remaining_ == 0:
      notify-done_
    return chunk

  notify-done_ -> none:
    if done_: return
    done_ = true
    if on-complete_:
      cb := on-complete_
      on-complete_ = null
      cb.call

/**
Streaming HTTP/1.1 `Transfer-Encoding: chunked` body reader with bounded chunk
headers and trailers.
*/
class ChunkedReader extends io.Reader:
  static MAX-CHUNK-LINE_ ::= 128

  raw-reader_/io.Reader
  max-trailer-size_/int
  on-complete_/Lambda? := null
  chunk-remaining_/int := 0
  need-crlf_/bool := false
  finished_/bool := false
  done_/bool := false

  constructor .raw-reader_ --max-trailer-size/int=DEFAULT-MAX-HEADER-SIZE --on-complete/Lambda?=null:
    max-trailer-size_ = max-trailer-size
    on-complete_ = on-complete

  read_ -> ByteArray?:
    if finished_:
      notify-done_
      return null

    while true:
      if chunk-remaining_ > 0:
        chunk := raw-reader_.read --max-size=chunk-remaining_
        if not chunk:
          throw "UNEXPECTED_EOF: truncated HTTP chunk"
        chunk-remaining_ -= chunk.size
        if chunk-remaining_ == 0:
          need-crlf_ = true
        return chunk

      if need-crlf_:
        consume-crlf_
        need-crlf_ = false

      line := read-crlf-line raw-reader_ --max-len=MAX-CHUNK-LINE_
      if line == null or line.is-empty:
        throw "PROTOCOL_ERROR: malformed HTTP chunk size line"
      semi := line.index-of ";"
      hex := (semi >= 0 ? line[..semi] : line).trim
      if hex.is-empty:
        throw "PROTOCOL_ERROR: empty HTTP chunk size"
      size := parse-hex_ hex
      if size == 0:
        skip-trailers_
        finished_ = true
        notify-done_
        return null
      chunk-remaining_ = size

  consume-crlf_ -> none:
    if not raw-reader_.try-ensure-buffered 2:
      throw "PROTOCOL_ERROR: missing CRLF after HTTP chunk data"
    b0 := raw-reader_.read-byte
    b1 := raw-reader_.read-byte
    if b0 != '\r' or b1 != '\n':
      throw "PROTOCOL_ERROR: missing CRLF after HTTP chunk data"

  skip-trailers_ -> none:
    total := 0
    while true:
      remaining := max-trailer-size_ - total
      if remaining <= 0:
        throw "HEADER_TOO_LARGE: chunk trailers exceed $max-trailer-size_ bytes"
      line := read-crlf-line raw-reader_ --max-len=remaining
      if line == null:
        throw "UNEXPECTED_EOF: truncated chunk trailers"
      total += line.size + 2
      if line.is-empty: return
      colon := line.index-of ":"
      if colon <= 0:
        throw "PROTOCOL_ERROR: malformed HTTP trailer line"
      name := line[..colon]
      if not is-valid-http-token name:
        throw "PROTOCOL_ERROR: invalid HTTP trailer name '$name'"
      validate-header-value (trim-ows line[colon + 1..])

  notify-done_ -> none:
    if done_: return
    done_ = true
    if on-complete_:
      cb := on-complete_
      on-complete_ = null
      cb.call

  static parse-hex_ s/string -> int:
    val := 0
    if s.size > 12: throw "PROTOCOL_ERROR: HTTP chunk size too large"
    s.do: | c |
      digit/int := 0
      if '0' <= c and c <= '9': digit = c - '0'
      else if 'a' <= c and c <= 'f': digit = 10 + (c - 'a')
      else if 'A' <= c and c <= 'F': digit = 10 + (c - 'A')
      else: throw "PROTOCOL_ERROR: invalid hex digit in chunk size"
      val = (val << 4) | digit
    return val

/**
Reader wrapper enforcing a per-read timeout and invoking an abort callback on error/timeout.
*/
class TimedBodyReader extends io.Reader:
  raw_/io.Reader
  timeout_/Duration
  on-error_/Lambda? := null

  constructor .raw_ .timeout_ on-error/Lambda?=null:
    on-error_ = on-error

  read_ -> ByteArray?:
    try:
      return with-timeout timeout_: raw_.read
    finally: | is-exception _ |
      if is-exception and on-error_:
        cb := on-error_
        on-error_ = null
        cb.call
    unreachable

/**
Streaming HTTP/1.1 body reader terminated by transport EOF.
*/
class UntilEofReader extends io.Reader:
  raw-reader_/io.Reader
  on-complete_/Lambda? := null
  verify-clean-eof_/Lambda? := null
  done_/bool := false

  constructor .raw-reader_ --on-complete/Lambda?=null --verify-clean-eof/Lambda?=null:
    on-complete_ = on-complete
    verify-clean-eof_ = verify-clean-eof

  read_ -> ByteArray?:
    if done_: return null
    chunk := raw-reader_.read
    if not chunk:
      done_ = true
      verify := verify-clean-eof_
      verify-clean-eof_ = null
      cb := on-complete_
      on-complete_ = null
      try:
        if verify: verify.call
      finally:
        if cb: cb.call
      return null
    return chunk
