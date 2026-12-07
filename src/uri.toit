// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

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

  constructor --.scheme --.host --.port --.path:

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
    trimmed := raw.trim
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

  /** Resolves a redirect `Location` header relative to this URI. */
  resolve location/string -> ParsedUri:
    loc := location.trim
    if loc.contains "://":
      return ParsedUri.parse loc
    if loc.starts-with "//":
      return ParsedUri.parse "$scheme:$loc"
    if loc.starts-with "/":
      frag := loc.index-of "#"
      clean := frag >= 0 ? loc[..frag] : loc
      return ParsedUri --scheme=scheme --host=host --port=port --path=clean
    // Relative path without leading '/': resolve against parent directory of current path.
    q := path.index-of "?"
    base-path := q >= 0 ? path[..q] : path
    last-slash := base-path.index-of --last "/"
    prefix := last-slash >= 0 ? base-path[..last-slash + 1] : "/"
    frag := loc.index-of "#"
    clean := frag >= 0 ? loc[..frag] : loc
    return ParsedUri --scheme=scheme --host=host --port=port --path="$prefix$clean"

  static parse-port_ s/string -> int:
    if s.is-empty: throw "INVALID_URI: empty port"
    p := int.parse s
    if p < 1 or p > 65535: throw "INVALID_URI: port out of range $p"
    return p
