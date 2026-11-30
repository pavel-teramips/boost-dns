//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_LOOKUP_HPP
#define BOOST_DNS_LOOKUP_HPP

#include <boost/dns/config.hpp>
#include <boost/dns/detail/config.hpp>

#include <boost/asio/ip/address.hpp>

#include <string>
#include <string_view>
#include <vector>

namespace boost {
namespace dns {

/// Which addresses a host lookup asks for.
enum class address_family {
    /// IPv6 and IPv4 (AAAA and A records), asked concurrently.
    any,

    /// IPv4 only (A records).
    ipv4,

    /// IPv6 only (AAAA records).
    ipv6
};

/// Options of a host lookup.
struct lookup_options {
    /// The address families to look up.
    address_family family = address_family::any;

    /// Answer from the hosts file when it names the host.
    bool use_hosts = true;

    /// Apply the search list and `ndots`, as `res_search` does; when false
    /// the name is asked as written, as `res_query` does.
    bool use_search = true;
};

/// Where the addresses of a successful lookup came from.
enum class answer_source {
    /// The host was an address literal.
    literal,

    /// The hosts file.
    hosts,

    /// A nameserver.
    dns
};

/// The addresses of a host.
struct lookup_result {
    /** IPv6 addresses first, then IPv4, each in the order the answer listed
        them, without duplicates. Never empty in a successful result.
    */
    std::vector<boost::asio::ip::address> addresses;

    /** The name the addresses belong to: the candidate name that answered,
        followed through its CNAME records, or the first name of the hosts
        file line. As the source spelled it, without a trailing dot.
    */
    std::string canonical_name;

    /// Where the addresses came from.
    answer_source source = answer_source::dns;
};

/// Why a name is on the search list of a lookup (glibc's `res_search`).
enum class candidate_kind {
    /// The name ended in a dot, or the search list is not used: asked as written, alone.
    as_is_only,

    /// The name has at least `ndots` dots: asked as written before the search list.
    /// Any failure moves on to the search list.
    as_is_first,

    /// The name with a search suffix. NXDOMAIN, no data and SERVFAIL move on to
    /// the next suffix; any other failure ends the list.
    search,

    /// The name has fewer than `ndots` dots: asked as written after the search
    /// list, whatever ended the list.
    as_is_last
};

/// A name a lookup asks the nameservers for.
struct search_candidate {
    std::string name;
    candidate_kind kind = candidate_kind::as_is_only;
};

/** The names a lookup of `host` asks for, in order, as glibc's `res_search`
    builds them (SPEC section 4, rules 2 and 4).

    A name ending in a dot, or any name when `use_search` is false, is the
    only candidate. Otherwise a name with at least `ndots` dots comes first,
    then the name with each search suffix, then (when it was not first) the
    name itself, unless a search entry is the root (`.`), which already asked
    it. A suffix that would make the name too long ends the list there, as
    it does in glibc; the name itself is still asked last when it was not first.
*/
BOOST_DNS_DECL std::vector<search_candidate> search_candidates(std::string_view host,
                                                                const config& c,
                                                                bool use_search = true);

} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/impl/lookup.ipp>
#endif

#endif // BOOST_DNS_LOOKUP_HPP
