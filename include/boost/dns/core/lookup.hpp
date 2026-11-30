//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_CORE_LOOKUP_HPP
#define BOOST_DNS_CORE_LOOKUP_HPP

#include <boost/dns/config.hpp>
#include <boost/dns/core/action.hpp>
#include <boost/dns/core/query.hpp>
#include <boost/dns/detail/config.hpp>
#include <boost/dns/lookup.hpp>

#include <boost/core/span.hpp>
#include <boost/system/error_code.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace boost {
namespace dns {
namespace core {

/** A host name resolved to addresses: the whole policy of SPEC section 4 as a
    state machine without I/O.

    An address literal is its own answer. A name in the hosts file is answered
    from it, when the file has an address of a requested family. Otherwise the
    lookup asks the nameservers for each of @ref search_candidates in turn,
    A and AAAA concurrently (one after the other with `config::single_request`),
    until a candidate has an address. Each question is a @ref query.

    The error of a failed lookup:
    - `error::invalid_name`, `error::name_too_long`: `host` is not a name;
    - `error::no_data`: the name exists without an address of the family, or
      an address literal of the other family was given;
    - `error::name_not_found`, `error::server_failure`, and the other errors of
      @ref query_result: as glibc's `res_search` chooses among its candidates;
      between the two families of one candidate the more informative one wins
      (no data, then no such name, then server failure, then the rest);
    - `error::malformed_reply`: an address record does not decode;
    - `boost::asio::error::operation_aborted`: cancelled.

    See @ref action for how a driver runs it. Movable, not copyable.
*/
class lookup {
public:
    /** Supplies the message IDs of the queries; they should be random
        (RFC 5452). If it throws `std::system_error` or `std::bad_alloc`, the
        lookup ends with that error rather than letting the exception out.
    */
    using id_generator = std::function<std::uint16_t()>;

    /** Prepares the lookup; nothing is sent until @ref start.

        @param c The configuration; the hosts table is consulted here, and the
        rest is copied.
        @param host A host name or an address literal.
        @param options Families, hosts file, search list.
        @param ids Called once per question sent.
        @param first_server Where each query starts in the server list; a
        resolver honouring `config::rotate` advances it per lookup.
        @param cache Consulted and filled by every question asked; none when
        null. It must outlive the lookup.
    */
    BOOST_DNS_DECL lookup(const config& c, std::string host, const lookup_options& options,
                          id_generator ids, std::size_t first_server = 0,
                          dns::cache* cache = nullptr);

    lookup(lookup&&) = default;
    lookup& operator=(lookup&&) = default;
    lookup(const lookup&) = delete;
    lookup& operator=(const lookup&) = delete;

    /// Answers from the literal or the hosts file, or asks the first candidate.
    BOOST_DNS_DECL void start(time_point now);

    /// See @ref query::on_datagram.
    BOOST_DNS_DECL void on_datagram(time_point now, channel_id channel,
                                    boost::span<const unsigned char> data, bool cut = false);

    /// See @ref query::on_stream_data.
    BOOST_DNS_DECL void on_stream_data(time_point now, channel_id channel,
                                       boost::span<const unsigned char> data);

    /// See @ref query::on_error.
    BOOST_DNS_DECL void on_error(time_point now, channel_id channel,
                                 const boost::system::error_code& ec);

    /// See @ref query::on_timeout.
    BOOST_DNS_DECL void on_timeout(time_point now);

    /// Closes every channel and finishes with `boost::asio::error::operation_aborted`.
    BOOST_DNS_DECL void cancel();

    /// The next action for the driver, or nothing until the next event.
    BOOST_DNS_DECL std::optional<action> next_action();

    /// The earliest deadline of the queries in flight; empty when none is.
    BOOST_DNS_DECL std::optional<time_point> deadline() const noexcept;

    /// Whether the lookup has finished.
    bool done() const noexcept { return done_; }

    /// Empty on success; see the class description.
    const boost::system::error_code& error() const noexcept { return error_; }

    /// The addresses; meaningful once @ref done without an error.
    const lookup_result& result() const noexcept { return result_; }

private:
    // One family's question for the current candidate.
    struct slot {
        std::optional<query> q;
        rr_type type = rr_type::a;
        std::uint32_t tag = 0; // the high half of its query's channel IDs
        bool asked = false;
        bool finished = false;
        boost::system::error_code error;
        std::vector<boost::asio::ip::address> addresses;
        std::string canonical_name;
    };

    void resolve_locally(const hosts_table& hosts);
    bool wants(const slot& s) const noexcept;
    void begin_candidate(time_point now);
    bool start_slot(time_point now, slot& s);
    void abort(boost::system::error_code ec);
    void pump(time_point now);
    void drain(slot& s);
    void collect(slot& s);
    void end_candidate(time_point now);
    boost::system::error_code search_error() const;
    void finish(boost::system::error_code ec);
    slot* slot_for(channel_id channel) noexcept;

    config config_; // without the hosts table
    std::string host_;
    lookup_options options_;
    id_generator ids_;
    std::size_t first_server_ = 0;
    dns::cache* cache_ = nullptr;

    std::vector<search_candidate> candidates_;
    std::size_t candidate_ = 0;
    bool list_ended_ = false; // a search candidate failed in a way that ends the list
    std::optional<boost::system::error_code> as_is_error_;
    bool got_no_data_ = false;
    bool got_server_failure_ = false;
    boost::system::error_code last_error_;

    std::array<slot, 2> slots_; // [0] AAAA, [1] A: the order of the result
    std::uint32_t tag_ = 0;

    // The queries of earlier candidates, kept to the end: the bytes of
    // their sends must stay valid while this object lives.
    std::vector<query> retired_;

    std::deque<action> actions_;
    std::optional<lookup_result> local_; // answered without the network
    boost::system::error_code local_error_;
    boost::system::error_code error_;
    lookup_result result_;
    bool started_ = false;
    bool done_ = false;
};

} // namespace core
} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/core/impl/lookup.ipp>
#endif

#endif // BOOST_DNS_CORE_LOOKUP_HPP
