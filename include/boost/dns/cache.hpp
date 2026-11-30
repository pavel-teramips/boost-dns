//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_CACHE_HPP
#define BOOST_DNS_CACHE_HPP

#include <boost/dns/core/action.hpp>
#include <boost/dns/detail/config.hpp>
#include <boost/dns/message.hpp>

#include <boost/core/span.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace boost {
namespace dns {

/** The bits of a query that change what a server answers, and so belong to
    the cache key with the question: a reply fetched with DNSSEC checking
    disabled must not answer a query that wants it checked.
*/
struct query_flags {
    /// RD: recursion desired.
    bool recursion_desired = true;

    /// CD: checking disabled.
    bool checking_disabled = false;

    /// DO: DNSSEC records requested (through the OPT record).
    bool dnssec_ok = false;
};

/// Limits of a @ref cache.
struct cache_options {
    /// The most entries held; the least recently used goes first.
    std::size_t max_entries = 1024;

    /// The longest a positive answer is kept, whatever its TTL says.
    std::chrono::seconds max_ttl{24 * 60 * 60};

    /// The longest a negative answer (NXDOMAIN, no data) is kept. RFC 2308
    /// section 5 suggests one to three hours.
    std::chrono::seconds max_negative_ttl{60 * 60};
};

/** A cache of nameserver replies, by question, honouring their TTLs.

    Replies are kept by question and by the @ref query_flags they were asked
    with. A reply with data is kept for the smallest TTL among its answer records;
    a negative reply (NXDOMAIN, or NOERROR without data) for the smaller of
    its SOA record's TTL and the SOA's minimum field (RFC 2308 section 5), and
    not at all without an SOA. A reply served from the cache has every TTL
    lowered by the time it spent there. Both are capped by @ref cache_options.

    A resolver given a cache (`set_cache`) consults it before asking, for
    every question a lookup or a query asks, and stores what comes back. One
    cache may serve several resolvers. Safe to use from several threads.
*/
class cache {
public:
    /// An empty cache.
    explicit cache(const cache_options& options = {}) : options_(options) {}

    cache(const cache&) = delete;
    cache& operator=(const cache&) = delete;

    /// A reply for `q`, asked with `flags`, still valid at `now`, with its TTLs lowered by its age.
    BOOST_DNS_DECL std::optional<std::vector<unsigned char>>
    find(const question& q, core::time_point now, const query_flags& flags = {});

    /** Keeps `reply` to `q`, asked with `flags` and received at `now`, if it
        may be cached: a NOERROR or NXDOMAIN reply that parses, with a TTL
        over zero. A TTL of 2^31 or more counts as zero (RFC 2181 section 8).
    */
    BOOST_DNS_DECL void store(const question& q, boost::span<const unsigned char> reply,
                              core::time_point now, const query_flags& flags = {});

    /// Drops every entry.
    BOOST_DNS_DECL void clear();

    /// The number of entries, expired ones included until they are looked up.
    BOOST_DNS_DECL std::size_t size() const;

private:
    struct entry {
        std::string key;
        std::vector<unsigned char> reply;
        core::time_point stored;
        core::time_point expires;
    };

    BOOST_DNS_DECL static std::optional<std::string> key_of(const question& q,
                                                            const query_flags& flags);

    cache_options options_;
    mutable std::mutex mutex_;
    std::list<entry> entries_; // most recently used first
    std::unordered_map<std::string, std::list<entry>::iterator> index_;
};

} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/impl/cache.ipp>
#endif

#endif // BOOST_DNS_CACHE_HPP
