//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_ENDPOINT_HPP
#define BOOST_DNS_ENDPOINT_HPP

#include <boost/dns/detail/config.hpp>
#include <boost/dns/types.hpp>

#include <boost/asio/ip/address.hpp>

#include <cstdint>
#include <string>

namespace boost {
namespace dns {

/** A nameserver address and port.

    A protocol-neutral value: the resolver reaches the same endpoint over UDP
    and, on truncation, TCP.
*/
struct endpoint {
    boost::asio::ip::address address;
    std::uint16_t port = default_port;
};

inline bool operator==(const endpoint& a, const endpoint& b) noexcept
{
    return a.address == b.address && a.port == b.port;
}

inline bool operator!=(const endpoint& a, const endpoint& b) noexcept
{
    return !(a == b);
}

/// Formats an endpoint as `192.0.2.1:53` or `[2001:db8::1]:53`.
BOOST_DNS_DECL std::string to_string(const endpoint& e);

} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/impl/endpoint.ipp>
#endif

#endif // BOOST_DNS_ENDPOINT_HPP
