//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_DETAIL_WIRE_HPP
#define BOOST_DNS_DETAIL_WIRE_HPP

#include <boost/dns/detail/config.hpp>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace boost {
namespace dns {
namespace detail {

// Big-endian ("network order") integer access, as RFC 1035 section 2.3.2.

inline std::uint16_t read_u16(const unsigned char* p) noexcept
{
    return static_cast<std::uint16_t>((static_cast<unsigned>(p[0]) << 8) | p[1]);
}

inline std::uint32_t read_u32(const unsigned char* p) noexcept
{
    return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

inline void write_u16(unsigned char* p, std::uint16_t v) noexcept
{
    p[0] = static_cast<unsigned char>(v >> 8);
    p[1] = static_cast<unsigned char>(v & 0xFF);
}

inline void write_u32(unsigned char* p, std::uint32_t v) noexcept
{
    p[0] = static_cast<unsigned char>(v >> 24);
    p[1] = static_cast<unsigned char>((v >> 16) & 0xFF);
    p[2] = static_cast<unsigned char>((v >> 8) & 0xFF);
    p[3] = static_cast<unsigned char>(v & 0xFF);
}

inline void append_u8(std::vector<unsigned char>& out, std::uint8_t v)
{
    out.push_back(static_cast<unsigned char>(v));
}

inline void append_u16(std::vector<unsigned char>& out, std::uint16_t v)
{
    out.push_back(static_cast<unsigned char>(v >> 8));
    out.push_back(static_cast<unsigned char>(v & 0xFF));
}

inline void append_u32(std::vector<unsigned char>& out, std::uint32_t v)
{
    out.push_back(static_cast<unsigned char>(v >> 24));
    out.push_back(static_cast<unsigned char>((v >> 16) & 0xFF));
    out.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
    out.push_back(static_cast<unsigned char>(v & 0xFF));
}

// ASCII-only case folding: DNS name comparison is case-insensitive for
// US-ASCII letters only (RFC 4343), whatever the C locale says.
inline unsigned char ascii_lower(unsigned char c) noexcept
{
    return (c >= 'A' && c <= 'Z') ? static_cast<unsigned char>(c + ('a' - 'A')) : c;
}

inline bool ascii_is_digit(unsigned char c) noexcept
{
    return c >= '0' && c <= '9';
}

inline bool ascii_is_hex_digit(unsigned char c) noexcept
{
    return ascii_is_digit(c) || (ascii_lower(c) >= 'a' && ascii_lower(c) <= 'f');
}

inline bool ascii_is_space(unsigned char c) noexcept
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

} // namespace detail
} // namespace dns
} // namespace boost

#endif // BOOST_DNS_DETAIL_WIRE_HPP
