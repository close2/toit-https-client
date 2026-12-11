// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import .headers show trim-ows

/**
Parsed HTTP/HTTPS/WS/WSS URI with host, port, scheme, and request-target path+query.
*/
class ParsedUri:
  /** Lower-case scheme (`"https"`, `"http"`, `"wss"`, or `"ws"`). */
  scheme/string
  /** Hostname or IP address (without `[` `]` brackets for IPv6). */
  host/string
  /** TCP port number (`443` / `80` default if omitted). */
  port/int
  /** Non-empty origin-form path + optional `?query` starting with `"/"`. */
  path/string

  constructor --.scheme --host/string --.port --.path:
    normalized-host := host.to-ascii-lower
    validate-host_ normalized-host
    validate-path_ path
    this.host = normalized-host

  /** Whether this URI uses TLS (`"https"` or `"wss"`). */
  is-tls -> bool:
    return scheme == "https" or scheme == "wss"

  /** Whether this URI uses WebSockets (`"wss"` or `"ws"`). */
  is-websocket -> bool:
    return scheme == "wss" or scheme == "ws"

  /** Canonical origin key `scheme://host:port` for connection/ticket matching. */
  origin-key -> string:
    return "$scheme://$host:$port"

  /** Host header value (brackets IPv6 literals and includes `:port` when non-default). */
  host-header -> string:
    base := (host.contains ":") ? "[$host]" : host
    default-port := is-tls ? 443 : 80
    return port == default-port ? base : "$base:$port"

  /** Parses an absolute URI string (`https://...`, `http://...`, `wss://...`, `ws://...`). */
  static parse raw/string -> ParsedUri:
    trimmed := trim-ows raw
    scheme-sep := trimmed.index-of "://"
    if scheme-sep < 0:
      throw "INVALID_URI: missing scheme in '$raw'"
    scheme := trimmed[..scheme-sep].to-ascii-lower
    if scheme != "https" and scheme != "http" and scheme != "wss" and scheme != "ws":
      throw "UNSUPPORTED_SCHEME: $scheme"

    rest := trimmed[scheme-sep + 3..]
    // Strip fragment if present.
    frag := rest.index-of "#"
    if frag >= 0: rest = rest[..frag]

    slash := rest.index-of "/"
    qmark := rest.index-of "?"
    auth-end := rest.size
    if slash >= 0: auth-end = min auth-end slash
    if qmark >= 0: auth-end = min auth-end qmark

    authority := rest[..auth-end]
    if authority.is-empty:
      throw "INVALID_URI: missing authority in '$raw'"
    if authority.contains "@":
      throw "INVALID_URI: userinfo not allowed in URI"

    path-part := rest[auth-end..]
    if path-part.is-empty:
      path-part = "/"
    else if path-part.starts-with "?":
      path-part = "/" + path-part

    host/string := ""
    port := (scheme == "https" or scheme == "wss") ? 443 : 80
    if authority.starts-with "[":
      close-b := authority.index-of "]"
      if close-b < 0: throw "INVALID_URI: unclosed IPv6 literal"
      host = authority[1..close-b]
      after := authority[close-b + 1..]
      if not after.is-empty:
        if not after.starts-with ":": throw "INVALID_URI: malformed port"
        port = parse-port_ after[1..]
    else:
      colon := authority.index-of ":"
      if colon >= 0:
        host = authority[..colon]
        port = parse-port_ authority[colon + 1..]
      else:
        host = authority

    if host.is-empty:
      throw "INVALID_URI: empty host in '$raw'"
    return ParsedUri --scheme=scheme --host=host --port=port --path=path-part

  /**
  Resolves a redirect `Location` header relative to this URI following
    RFC 3986 Section 5.2 (including dot-segment removal). Fragments are dropped.
  */
  resolve location/string -> ParsedUri:
    loc := trim-ows location
    frag := loc.index-of "#"
    if frag >= 0: loc = loc[..frag]
    if has-uri-scheme_ loc:
      // RFC 3986 5.2.2: T.path = remove_dot_segments(R.path).
      return (ParsedUri.parse loc).with-normalized-path_
    if loc.starts-with "//":
      return (ParsedUri.parse "$scheme:$loc").with-normalized-path_

    ref-path := loc
    ref-query/string? := null
    q := loc.index-of "?"
    if q >= 0:
      ref-path = loc[..q]
      ref-query = loc[q + 1..]

    base-path := path
    base-query/string? := null
    bq := path.index-of "?"
    if bq >= 0:
      base-path = path[..bq]
      base-query = path[bq + 1..]

    target-path/string := ?
    target-query/string? := ?
    if ref-path.is-empty:
      target-path = base-path
      target-query = ref-query != null ? ref-query : base-query
    else:
      if ref-path.starts-with "/":
        target-path = remove-dot-segments ref-path
      else:
        // RFC 3986 5.2.3 merge: the base always has an authority and a non-empty path.
        last-slash := base-path.index-of --last "/"
        merged := last-slash >= 0 ? "$base-path[..last-slash + 1]$ref-path" : "/$ref-path"
        target-path = remove-dot-segments merged
      target-query = ref-query
    if not target-path.starts-with "/": target-path = "/$target-path"
    full := target-query != null ? "$target-path?$target-query" : target-path
    return ParsedUri --scheme=scheme --host=host --port=port --path=full

  with-normalized-path_ -> ParsedUri:
    q := path.index-of "?"
    p := q >= 0 ? path[..q] : path
    normalized := remove-dot-segments p
    if not normalized.starts-with "/": normalized = "/$normalized"
    if normalized == p: return this
    full := q >= 0 ? "$normalized$path[q..]" : normalized
    return ParsedUri --scheme=scheme --host=host --port=port --path=full

  /** Removes `.` and `..` segments from $input as specified by RFC 3986 Section 5.2.4. */
  static remove-dot-segments input/string -> string:
    if not input.contains ".": return input
    output := []  // List of segment strings, each starting with "/" (or not, for a relative first segment).
    in := input
    while not in.is-empty:
      if in.starts-with "../":
        in = in[3..]
      else if in.starts-with "./":
        in = in[2..]
      else if in.starts-with "/./":
        in = in[2..]
      else if in == "/.":
        in = "/"
      else if in.starts-with "/../":
        in = in[3..]
        if not output.is-empty: output.remove-last
      else if in == "/..":
        in = "/"
        if not output.is-empty: output.remove-last
      else if in == "." or in == "..":
        in = ""
      else:
        start := in.starts-with "/" ? 1 : 0
        next := in.index-of "/" start
        if next < 0: next = in.size
        output.add in[..next]
        in = in[next..]
    return output.join ""

  static parse-port_ s/string -> int:
    if s.is-empty: throw "INVALID_URI: empty port"
    s.do: | c |
      if c < '0' or c > '9': throw "INVALID_URI: invalid port '$s'"
    p := int.parse s
    if p < 1 or p > 65535: throw "INVALID_URI: port out of range $p"
    return p

  /** Whether $s starts with an RFC 3986 `scheme ":"` (before any `/`, `?` or `#`). */
  static has-uri-scheme_ s/string -> bool:
    if s.is-empty: return false
    c0 := s.at --raw 0
    if not (('A' <= c0 and c0 <= 'Z') or ('a' <= c0 and c0 <= 'z')):
      return false
    for i := 1; i < s.size; i++:
      c := s.at --raw i
      if c == ':': return true
      if ('A' <= c and c <= 'Z') or ('a' <= c and c <= 'z') or ('0' <= c and c <= '9') or
          c == '+' or c == '-' or c == '.':
        continue
      return false
    return false

  static validate-host_ h/string -> none:
    if h.is-empty: throw "INVALID_URI: empty host"
    for i := 0; i < h.size; i++:
      b := h.at --raw i
      if b <= 0x20 or b >= 0x7f or b == '/' or b == '?' or b == '#' or b == '@' or b == '\\':
        throw "INVALID_URI: illegal character in host"

  static validate-path_ p/string -> none:
    if not p.starts-with "/": throw "INVALID_URI: path must start with '/'"
    for i := 0; i < p.size; i++:
      b := p.at --raw i
      if b <= 0x20 or b == 0x7f:
        throw "INVALID_URI: illegal character in path"
