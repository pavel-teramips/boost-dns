//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_CORE_QUERY_HPP
#define BOOST_DNS_CORE_QUERY_HPP

#include <boost/dns/config.hpp>
#include <boost/dns/core/action.hpp>
#include <boost/dns/detail/config.hpp>
#include <boost/dns/endpoint.hpp>
#include <boost/dns/message.hpp>
#include <boost/dns/types.hpp>

#include <boost/core/span.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <vector>

namespace boost {
namespace dns {

class cache;
struct query_flags;

namespace core {

/// Settings of one @ref query that are not part of the resolver's @ref config.
struct query_settings {
    /// Set the RD bit: ask the server to resolve recursively.
    bool recursion_desired = true;

    /// Set the CD bit: ask the server not to validate DNSSEC.
    bool checking_disabled = false;

    /// Set the DO bit in the OPT record: ask for DNSSEC records. Needs `config::edns0`.
    bool dnssec_ok = false;

    /** The index of the nameserver the first pass starts at, modulo their
        number. A resolver honouring `config::rotate` advances it per query.
    */
    std::size_t first_server = 0;

    /** Placed in the high 32 bits of every channel ID the query opens. A
        @ref lookup gives each of its queries a different tag, so that their
        channels never collide.
    */
    std::uint32_t channel_tag = 0;

    /** A cache consulted before asking and filled with what is answered;
        none when null. It must outlive the query.
    */
    dns::cache* cache = nullptr;
};

/// How a @ref query ended.
struct query_result {
    /** Empty when a server answered with data for the question; otherwise:
        - `error::name_not_found` (NXDOMAIN) or `error::no_data` (NOERROR
          without data of the type): a final answer, and `message` holds it;
        - `error::server_failure`, `error::refused`, `error::not_implemented`,
          `error::format_error`, `error::truncated_tcp_failed`,
          `error::timeout`, or the error a socket reported: no server
          answered, and this is the most informative failure seen;
        - `error::no_nameservers`, `error::invalid_name`, `error::name_too_long`:
          the query could not be sent;
        - `boost::asio::error::operation_aborted`: the query was cancelled.
    */
    boost::system::error_code error;

    /// The accepted reply, whole; empty when no server answered.
    std::vector<unsigned char> message;

    /// The index, in `config::nameservers`, of the server that answered.
    std::size_t server = 0;

    /// Whether the reply came over TCP (after a truncated UDP reply).
    bool tcp = false;

    /// Whether the reply came from the cache, with its TTLs aged; `server` is then 0.
    bool from_cache = false;
};

/** One question asked of the configured nameservers: the policy of
    SPEC section 4, rules 3 to 6, as a state machine without I/O.

    The query sends the question to one nameserver at a time, in order from
    `settings.first_server`, waiting for each the time glibc waits, for
    `config::attempts` passes. It keeps one UDP socket per server it has
    asked, so that a slow server's reply still counts after the query has
    moved on. A truncated reply is asked again over TCP; a server that
    rejects EDNS0 is asked again without it.

    See @ref action for how a driver runs it. The object is movable, not
    copyable: the bytes of a pending `send` point into it.
*/
class query {
public:
    /** Prepares the query; nothing is sent until @ref start.

        @param c The nameservers, `timeout`, `attempts`, `edns0` and
        `udp_payload` are copied; the rest of `c` is not used.
        @param q The question.
        @param id The message ID, which should be random (RFC 5452).
        @param settings Flags and the first server.
    */
    BOOST_DNS_DECL query(const config& c, dns::question q, std::uint16_t id,
                         const query_settings& settings = {});

    query(query&&) = default;
    query& operator=(query&&) = default;
    query(const query&) = delete;
    query& operator=(const query&) = delete;

    /// Sends the question to the first nameserver.
    BOOST_DNS_DECL void start(time_point now);

    /** A datagram arrived on a UDP channel. `cut` says the receive buffer
        may have cut it short: the driver sizes its buffer one byte past the
        advertised payload, and a datagram that fills it, or that the
        platform reports as too large, is passed with `cut`. A reply cut
        short is treated as truncated: the server is asked again over TCP.
    */
    BOOST_DNS_DECL void on_datagram(time_point now, channel_id channel,
                                    boost::span<const unsigned char> data, bool cut = false);

    /// Bytes arrived on a TCP channel; any split of the stream is accepted.
    BOOST_DNS_DECL void on_stream_data(time_point now, channel_id channel,
                                       boost::span<const unsigned char> data);

    /** A channel failed: a send or receive error (an ICMP port unreachable
        surfaces here on a connected UDP socket), a failed TCP connect, or
        the end of a TCP stream.
    */
    BOOST_DNS_DECL void on_error(time_point now, channel_id channel,
                                 const boost::system::error_code& ec);

    /// The driver's timer fired. Early or repeated calls are harmless.
    BOOST_DNS_DECL void on_timeout(time_point now);

    /// Closes every channel and finishes with `boost::asio::error::operation_aborted`.
    BOOST_DNS_DECL void cancel();

    /// The next action for the driver, or nothing until the next event.
    BOOST_DNS_DECL std::optional<action> next_action();

    /// When the driver should call @ref on_timeout; empty once done.
    std::optional<time_point> deadline() const noexcept { return deadline_; }

    /// Whether the query has finished.
    bool done() const noexcept { return done_; }

    /// The outcome; meaningful once @ref done.
    const query_result& result() const noexcept { return result_; }

    /// The question asked.
    const dns::question& question() const noexcept { return question_; }

    /// The message ID.
    std::uint16_t id() const noexcept { return id_; }

private:
    struct server_state {
        channel_id udp = 0;                 // 0: no socket open
        channel_id tcp = 0;                 // 0: no connection open
        bool plain = false;                 // the server rejected OPT; ask without
        std::vector<unsigned char> stream;  // TCP bytes not yet a whole message
    };

    // Failures seen, for the error of a query no server answered.
    enum failure_bit : unsigned {
        saw_server_failure = 1u << 0,
        saw_refused = 1u << 1,
        saw_not_implemented = 1u << 2,
        saw_format_error = 1u << 3,
        saw_tcp_failure = 1u << 4,
        saw_timeout = 1u << 5,
        saw_io_error = 1u << 6
    };

    query_flags cache_flags(bool without_opt) const noexcept;
    std::size_t current_server() const noexcept;
    std::chrono::milliseconds attempt_timeout(std::size_t server) const noexcept;
    channel_id new_channel() noexcept;
    void push(action_type type, channel_id channel);
    void send(channel_id channel, const std::vector<unsigned char>& bytes);
    void begin_attempt(time_point now);
    void begin_tcp(time_point now, std::size_t server);
    void resend_plain(time_point now, std::size_t server);
    void advance(time_point now);
    void record_failure(rcode code) noexcept;
    void tcp_failed(time_point now, std::size_t server);
    void handle_reply(time_point now, std::size_t server, boost::span<const unsigned char> data,
                      bool tcp, bool cut = false);
    void finish_answer(time_point now, std::size_t server, boost::span<const unsigned char> data,
                       bool tcp);
    void finish_message(std::vector<unsigned char> message);
    void finish(boost::system::error_code ec);
    boost::system::error_code exhausted_error() const noexcept;
    bool waiting_on(std::size_t server, bool tcp) const noexcept;

    std::vector<endpoint> servers_;
    std::vector<server_state> state_;
    std::chrono::milliseconds timeout_{5000};
    std::size_t attempts_ = 2;
    std::size_t udp_payload_ = 1232;
    bool edns0_ = true;
    dns::question question_;
    std::uint16_t id_ = 0;
    query_settings settings_;

    // The question in its four forms, encoded once at start: the bytes of a
    // pending send point into these.
    std::vector<unsigned char> udp_edns_;
    std::vector<unsigned char> udp_plain_;
    std::vector<unsigned char> tcp_edns_;
    std::vector<unsigned char> tcp_plain_;

    std::deque<action> actions_;
    std::optional<time_point> deadline_;
    std::size_t pass_ = 0;
    std::size_t step_ = 0;     // position in this pass; the server is first_server + step_
    bool tcp_phase_ = false;   // waiting on TCP to the current server
    std::uint32_t serial_ = 0; // low half of the last channel ID
    unsigned failures_ = 0;
    boost::system::error_code io_error_;
    query_result result_;
    bool started_ = false;
    bool done_ = false;
};

} // namespace core
} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/core/impl/query.ipp>
#endif

#endif // BOOST_DNS_CORE_QUERY_HPP
