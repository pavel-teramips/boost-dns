//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_CONFIG_HPP
#define BOOST_DNS_CONFIG_HPP

#include <boost/dns/detail/config.hpp>
#include <boost/dns/endpoint.hpp>
#include <boost/dns/hosts.hpp>

#include <chrono>
#include <cstddef>
#include <string>
#include <vector>

namespace boost {
namespace dns {

/** Resolver configuration: what `resolv.conf` and the hosts file express.

    A plain value. The resolver takes it by value; reloading is the user's
    decision. The defaults are glibc's. A default-constructed `config` names
    no nameserver; @ref parse_resolv_conf and the platform readers supply
    `127.0.0.1:53` when nothing is configured, as glibc does.
*/
struct config {
    /// Nameservers in the order they are tried. At most three are read from `resolv.conf`.
    std::vector<endpoint> nameservers;

    /// Suffixes appended to names with fewer than `ndots` dots (and tried after an
    /// as-is query otherwise).
    std::vector<std::string> search;

    /// A name with at least this many dots is tried as-is before the search list.
    int ndots = 1;

    /// The base timeout of one query to one server; later passes wait longer.
    std::chrono::milliseconds timeout{5000};

    /// Passes over the nameserver list before a name is given up on.
    int attempts = 2;

    /// Start each query at a different nameserver, round-robin.
    bool rotate = false;

    /// Advertise EDNS0 (RFC 6891) with `udp_payload`; fall back on a server that rejects it.
    bool edns0 = true;

    /// The UDP payload size advertised through EDNS0.
    std::size_t udp_payload = 1232;

    /// Ask for A and AAAA one after the other instead of concurrently.
    bool single_request = false;

    /// The hosts file table consulted before the network.
    hosts_table hosts;
};

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_CONFIG_HPP
