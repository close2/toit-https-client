// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/** Package version, used in the default `User-Agent` header. */
VERSION ::= "0.2.0"

/** Default `User-Agent` request header value. */
USER-AGENT ::= "toit-https-client/$VERSION"

/** Default maximum size of the response status line plus headers (and of chunk trailers). */
DEFAULT-MAX-HEADER-SIZE ::= 8192

/** Default deadline for each blocking read (status line + headers, each body read). */
DEFAULT-READ-TIMEOUT ::= Duration --s=30

/** Default deadline for each individual socket write. */
DEFAULT-WRITE-TIMEOUT ::= Duration --s=30

/**
Default cap (`32 KB`) when buffering a response body in memory via
  `Response.read-all`, `Response.read-string` or `Response.json`.
*/
DEFAULT-MAX-BODY-SIZE ::= 32_768

/** Default maximum size of a (reassembled) WebSocket message. */
DEFAULT-MAX-MESSAGE-SIZE ::= 65_536
