//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_DETAIL_ADDRESS_HPP
#define BOOST_DNS_DETAIL_ADDRESS_HPP

#include <boost/dns/detail/config.hpp>
#include <boost/dns/detail/wire.hpp>

#include <boost/asio/ip/address.hpp>
#include <boost/system/error_code.hpp>

#include <cstddef>
#include <string>
#include <string_view>

namespace boost {
namespace dns {
namespace detail {

// Whether `text` is an IPv4 address in the one form inet_pton(3) accepts:
// four decimal parts of one to three digits, each at most 255, without
// leading zeros.
inline bool is_dotted_quad(std::string_view text) noexcept
{
    std::size_t parts = 0;
    std::size_t i = 0;
    while (i < text.size()) {
        const std::size_t start = i;
        unsigned value = 0;
        while (i < text.size() && ascii_is_digit(static_cast<unsigned char>(text[i]))) {
            value = value * 10u + (static_cast<unsigned>(static_cast<unsigned char>(text[i])) - '0');
            ++i;
            if (i - start > 3) {
                return false;
            }
        }
        const std::size_t digits = i - start;
        if (digits == 0 || value > 255 || (digits > 1 && text[start] == '0')) {
            return false;
        }
        ++parts;
        if (i == text.size()) {
            break;
        }
        if (text[i] != '.' || parts == 4) {
            return false;
        }
        ++i;
        if (i == text.size()) {
            return false; // a trailing dot
        }
    }
    return parts == 4;
}

// Whether `text` can be an IPv6 address, optionally with a `%scope` suffix:
// hex digits, colons and dots (an embedded IPv4 tail), at least two colons.
// Asio checks the rest; this only keeps out the forms some platform parsers
// accept and inet_pton(3) does not, such as `[::1]` or a `:port` suffix.
inline bool is_ipv6_shaped(std::string_view text) noexcept
{
    const std::string_view address = text.substr(0, text.find('%'));
    std::size_t colons = 0;
    for (char ch : address) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c == ':') {
            ++colons;
        } else if (!ascii_is_hex_digit(c) && c != '.') {
            return false;
        }
    }
    return colons >= 2;
}

// Parses an address the way inet_pton(3) does on every platform. Asio's
// make_address follows the platform parser, and on Windows that one also
// accepts `10.0.0.1:53` (as 10.0.0.1) and other forms a resolv.conf or hosts
// file must reject.
inline boost::asio::ip::address parse_address(std::string_view text,
                                              boost::system::error_code& ec)
{
    if (!is_dotted_quad(text) && !is_ipv6_shaped(text)) {
        ec = boost::asio::error::invalid_argument;
        return boost::asio::ip::address();
    }
    return boost::asio::ip::make_address(std::string(text), ec);
}

} // namespace detail
} // namespace dns
} // namespace boost

#endif // BOOST_DNS_DETAIL_ADDRESS_HPP
