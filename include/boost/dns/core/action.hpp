//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_CORE_ACTION_HPP
#define BOOST_DNS_CORE_ACTION_HPP

#include <boost/dns/detail/config.hpp>
#include <boost/dns/endpoint.hpp>

#include <boost/core/span.hpp>

#include <chrono>
#include <cstdint>

namespace boost {
namespace dns {

/** The sans-I/O core: the resolution policy as state machines that own no
    sockets, read no clock and start no threads.

    A driver (the Asio resolver, the Corosio resolver, or a test) feeds a
    @ref core::query or @ref core::lookup events, each with the current time,
    and then pulls @ref core::action values until none remain: open a socket,
    send bytes, close a socket, or finish. After every call it sets one timer
    for the object's `deadline()` and, when that timer fires, calls
    `on_timeout(now)`. A timer that fires early or late is harmless: the core
    compares `now` with its own deadlines.

    @code
    core::lookup l(cfg, "example.com", {}, next_id);
    l.start(clock::now());
    for (;;) {
        while (auto a = l.next_action())
            perform(*a);                 // open_udp, open_tcp, send, close, done
        if (l.done())
            break;
        wait_until(*l.deadline());       // or a socket becomes readable
        // l.on_datagram(now, channel, bytes) / l.on_timeout(now) / ...
    }
    @endcode
*/
namespace core {

/// The clock every time input to the core is measured on.
using clock_type = std::chrono::steady_clock;

/// A moment on @ref clock_type.
using time_point = clock_type::time_point;

/** Identifies one socket the core asked the driver to open.

    An ID is never handed out twice by one @ref query or @ref lookup, so an
    event that arrives for a channel the core has already closed (a
    completion that was queued before the close) is recognised and ignored,
    never taken for data on a newer socket. The high 32 bits name the query
    inside a lookup; the low 32 bits count. Zero is never an ID.
*/
using channel_id = std::uint64_t;

/// What the driver is asked to do.
enum class action_type {
    /// Open a UDP socket connected to `server`, and deliver every datagram it
    /// receives through `on_datagram` and every error through `on_error`.
    open_udp,

    /// Open a TCP connection to `server`, and deliver the bytes it receives
    /// through `on_stream_data` and a failure or end of stream through
    /// `on_error`. A `send` may follow before the connection is established;
    /// the driver writes it once connected.
    open_tcp,

    /// Send `data` on `channel`. The bytes stay valid while the object that
    /// produced the action is alive; a driver that sends asynchronously may
    /// use them in place. On a TCP channel they include the two-byte length
    /// prefix (RFC 7766 section 8).
    send,

    /// Close `channel`. No further event is expected for it, and any that
    /// arrives is ignored.
    close,

    /// The operation has finished; read its result. No action follows.
    done
};

/// One step for the driver to perform; which members are set depends on `type`.
struct action {
    action_type type = action_type::done;

    /// The socket the action concerns (every type except `done`).
    channel_id channel = 0;

    /// The nameserver to connect to (`open_udp`, `open_tcp`).
    endpoint server;

    /// The bytes to send (`send`).
    boost::span<const unsigned char> data;
};

} // namespace core
} // namespace dns
} // namespace boost

#endif // BOOST_DNS_CORE_ACTION_HPP
