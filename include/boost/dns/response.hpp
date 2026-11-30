//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_RESPONSE_HPP
#define BOOST_DNS_RESPONSE_HPP

#include <boost/dns/detail/config.hpp>
#include <boost/dns/endpoint.hpp>
#include <boost/dns/message.hpp>
#include <boost/dns/types.hpp>

#include <chrono>
#include <utility>
#include <vector>

namespace boost {
namespace dns {

/** A nameserver's reply to a query, owned.

    Also delivered with `error::name_not_found` and `error::no_data`, whose
    authority section carries the SOA record that bounds how long the
    negative answer may be cached (RFC 2308). Empty when no server replied.
*/
class response {
public:
    /// An empty response: no message.
    response() = default;

    /// Takes ownership of a reply that parses as a message.
    response(std::vector<unsigned char> message, endpoint server, bool tcp,
             std::chrono::steady_clock::duration round_trip, bool from_cache = false)
        : message_(std::move(message))
        , server_(server)
        , tcp_(tcp)
        , from_cache_(from_cache)
        , round_trip_(round_trip)
    {}

    /// Whether a reply is held.
    bool empty() const noexcept { return message_.empty(); }

    /// The reply parsed; valid while this object is and is not modified. Not for an empty response.
    BOOST_DNS_DECL message_view message() const noexcept;

    /// The reply's response code, extended by its OPT record when present;
    /// NOERROR for an empty response.
    rcode response_code() const noexcept
    {
        return empty() ? rcode::noerror : message().response_code();
    }

    /// The reply's bytes.
    const std::vector<unsigned char>& data() const noexcept { return message_; }

    /// The server that replied; unspecified for a reply from the cache.
    const endpoint& server() const noexcept { return server_; }

    /// Whether the reply came from the resolver's cache, its TTLs aged.
    bool from_cache() const noexcept { return from_cache_; }

    /// Whether the reply came over TCP.
    bool tcp() const noexcept { return tcp_; }

    /// From the last send to that server to the reply, as seen by the resolver.
    std::chrono::steady_clock::duration round_trip() const noexcept { return round_trip_; }

private:
    std::vector<unsigned char> message_;
    endpoint server_;
    bool tcp_ = false;
    bool from_cache_ = false;
    std::chrono::steady_clock::duration round_trip_{};
};

} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/impl/response.ipp>
#endif

#endif // BOOST_DNS_RESPONSE_HPP
