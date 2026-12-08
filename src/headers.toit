// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

/** Returns whether $s is a non-empty RFC 9110 Section 5.6.2 `token` (`1*tchar`). */
is-valid-http-token s/string -> bool:
  if s.is-empty: return false
  for i := 0; i < s.size; i++:
    b := s.at --raw i
    if ('0' <= b and b <= '9') or ('A' <= b and b <= 'Z') or ('a' <= b and b <= 'z'):
      continue
    if b == '!' or b == '#' or b == '$' or b == '%' or b == '&' or b == '\'' or
        b == '*' or b == '+' or b == '-' or b == '.' or b == '^' or b == '_' or
        b == '`' or b == '|' or b == '~':
      continue
    return false
  return true

/** Throws `"INVALID_HEADER_NAME"` if $name is not a valid RFC 9110 `token`. */
validate-header-name name/string -> none:
  if not is-valid-http-token name:
    throw "INVALID_HEADER_NAME: '$name'"

/** Throws `"INVALID_HEADER_VALUE"` if $value contains `\r`, `\n`, `\x00`, or CTLs. */
validate-header-value value/string -> none:
  for i := 0; i < value.size; i++:
    b := value.at --raw i
    if b == 0x00 or (b < 0x20 and b != '\t') or b == 0x7f:
      throw "INVALID_HEADER_VALUE"

/**
Case-insensitive HTTP header map preserving insertion order.
*/
class Headers:
  keys_/Map := {:}    // lower-name -> original-name
  values_/Map := {:}  // lower-name -> List<string>

  /** Returns a list of all values for $name (case-insensitive), or `[]` if absent. */
  get name/string -> List:
    v := values_.get name.to-ascii-lower
    return v ? (v as List).copy : []

  /** Returns the last value for $name (case-insensitive), or `null` if absent. */
  single name/string -> string?:
    v := values_.get name.to-ascii-lower
    if not v: return null
    list := v as List
    if list.is-empty: return null
    return list.last as string

  /** Replaces all values for $name with $value. */
  set name/string value/string -> none:
    validate-header-name name
    validate-header-value value
    lower := name.to-ascii-lower
    keys_[lower] = name
    values_[lower] = [value]

  /** Appends $value to $name. */
  add name/string value/string -> none:
    validate-header-name name
    validate-header-value value
    lower := name.to-ascii-lower
    if not keys_.contains lower:
      keys_[lower] = name
      values_[lower] = [value]
    else:
      (values_[lower] as List).add value

  /** Removes all values for $name. */
  remove name/string -> none:
    lower := name.to-ascii-lower
    keys_.remove lower
    values_.remove lower

  /** Whether $name is present. */
  contains name/string -> bool:
    return values_.contains name.to-ascii-lower

  /** Returns a deep copy of these headers. */
  copy -> Headers:
    out := Headers
    keys_.do: | lower orig |
      out.keys_[lower] = orig
      out.values_[lower] = (values_[lower] as List).copy
    return out

  /** Iterates over each `(name/string value/string)` pair in insertion order. */
  do [block] -> none:
    keys_.do: | lower orig |
      list := values_[lower] as List
      list.do: | val |
        block.call orig val
