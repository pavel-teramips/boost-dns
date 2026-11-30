//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_DETAIL_RANDOM_HPP
#define BOOST_DNS_DETAIL_RANDOM_HPP

#include <boost/dns/detail/config.hpp>

#include <cstdint>
#include <random>

namespace boost {
namespace dns {
namespace detail {

// A message ID an off-path attacker cannot predict (RFC 5452 section 9.2):
// std::random_device draws from the operating system's generator on every
// platform this library supports (getrandom or /dev/urandom, BCryptGenRandom,
// arc4random).
inline std::uint16_t random_id()
{
    std::random_device device;
    return static_cast<std::uint16_t>(device() & 0xFFFFu);
}

} // namespace detail
} // namespace dns
} // namespace boost

#endif // BOOST_DNS_DETAIL_RANDOM_HPP
