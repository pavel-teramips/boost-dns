//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_NAME_HPP
#define BOOST_DNS_NAME_HPP

#include <boost/dns/detail/config.hpp>
#include <boost/dns/error.hpp>

#include <boost/core/span.hpp>
#include <boost/system/result.hpp>

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace boost {
namespace dns {

/** @file
    Domain names in presentation and wire form.

    Presentation form is the familiar dotted text: `www.example.com`. A
    trailing dot is accepted on input and never produced on output; the root
    is written `.`. Inside a label, `\.` and `\\` stand for a literal dot and
    backslash, and `\DDD` (three decimal digits) for any byte. Decoding
    escapes exactly those bytes, plus every byte outside printable ASCII, so
    a decoded name round-trips through the encoder unchanged and is safe to
    print. Names are bytes, not hostnames: the codec does not restrict the
    characters of a label (RFC 2181 section 11).

    Wire form is the sequence of length-prefixed labels of RFC 1035 section
    3.1, possibly compressed with pointers (section 4.1.4).
*/

/** Appends the wire form of a presentation-form name to `out`, uncompressed.

    @return An empty error code on success; `error::invalid_name` for an empty
    label, a label over 63 bytes, or a bad escape; `error::name_too_long` when
    the wire form would exceed 255 bytes. On error `out` is unchanged.
*/
BOOST_DNS_DECL boost::system::error_code encode_name(std::string_view name,
                                                     std::vector<unsigned char>& out);

/// Checks a presentation-form name without encoding it; same codes as @ref encode_name.
BOOST_DNS_DECL boost::system::error_code validate_name(std::string_view name) noexcept;

/** Decodes the name at `offset` in `message` into presentation form.

    Compression pointers are followed. The decoder rejects a pointer that does
    not point strictly backwards (which also ends every loop), the retired
    label types 0x40 and 0x80, a label over 63 bytes, a name over 255 wire
    bytes, and anything running past the end of the message.

    @return The offset just past the name's representation at `offset` (past the
    pointer when it ends in one), or `error::malformed_reply`.
*/
BOOST_DNS_DECL boost::system::result<std::size_t>
decode_name(boost::span<const unsigned char> message, std::size_t offset, std::string& out);

/// Validates the name at `offset` as @ref decode_name does, without producing text.
BOOST_DNS_DECL boost::system::result<std::size_t>
skip_name(boost::span<const unsigned char> message, std::size_t offset) noexcept;

/** Compares two presentation-form names as the DNS does: case-insensitively
    for ASCII letters, ignoring a trailing dot, with escapes resolved.
    Two names that are not both valid compare unequal.
*/
BOOST_DNS_DECL bool name_equal(std::string_view a, std::string_view b) noexcept;

/** The canonical presentation form of a name: ASCII letters lowercased,
    escapes normalised, no trailing dot (the root is `.`). Suitable as a
    cache or table key. Fails with the codes of @ref encode_name.
*/
BOOST_DNS_DECL boost::system::result<std::string> canonical_name(std::string_view name);

} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/impl/name.ipp>
#endif

#endif // BOOST_DNS_NAME_HPP
