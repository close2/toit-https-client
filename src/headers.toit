// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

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
    lower := name.to-ascii-lower
    keys_[lower] = name
    values_[lower] = [value]

  /** Appends $value to $name. */
  add name/string value/string -> none:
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
