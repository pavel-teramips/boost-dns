//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_COROSIO_RESOLVER_HPP
#define BOOST_DNS_COROSIO_RESOLVER_HPP

// The resolver for Boost.Corosio: C++20, and only when Corosio is available.

#include <boost/dns/cache.hpp>
#include <boost/dns/config.hpp>
#include <boost/dns/core/lookup.hpp>
#include <boost/dns/core/query.hpp>
#include <boost/dns/detail/random.hpp>
#include <boost/dns/lookup.hpp>
#include <boost/dns/response.hpp>
#include <boost/dns/system.hpp>

#include <boost/assert.hpp>
#include <boost/capy/buffers.hpp>
#include <boost/capy/cond.hpp>
#include <boost/capy/error.hpp>
#include <boost/capy/ex/async_event.hpp>
#include <boost/capy/ex/run.hpp>
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/ex/strand.hpp>
#include <boost/capy/results.hpp>
#include <boost/capy/task.hpp>
#include <boost/capy/write.hpp>
#include <boost/corosio/endpoint.hpp>
#include <boost/corosio/io_context.hpp>
#include <boost/corosio/tcp_socket.hpp>
#include <boost/corosio/timeout.hpp>
#include <boost/corosio/udp_socket.hpp>

#include <chrono>
#include <cstdint>
#include <deque>
#include <exception>
#include <map>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace boost {
namespace dns {

namespace detail {

inline boost::corosio::endpoint to_corosio(const endpoint& e)
{
    if (e.address.is_v4()) {
        return boost::corosio::endpoint(
            boost::corosio::ipv4_address(e.address.to_v4().to_bytes()), e.port);
    }
    const auto v6 = e.address.to_v6();
    return boost::corosio::endpoint(boost::corosio::ipv6_address(v6.to_bytes(), v6.scope_id()),
                                    e.port);
}

/** Runs a core::query or core::lookup on Corosio sockets.

    Everything of one operation runs on one strand: the loop that feeds the
    core, and two coroutines per channel, one that connects and reads, one
    that writes. The loop waits for either an event from a channel or the
    core's deadline; the caller's stop token cancels the operation. Before
    the loop returns, every channel coroutine has finished.
*/
template <class Core, class Strand>
class corosio_operation {
public:
    corosio_operation(boost::corosio::io_context& ioc, Strand strand, Core core,
                      std::size_t udp_buffer_size)
        : ioc_(ioc)
        , strand_(std::move(strand))
        , core_(std::move(core))
        , udp_buffer_size_(udp_buffer_size)
    {}

    // Drives the core to its end; true when it ended by cancellation. Every
    // channel coroutine has finished when it returns, also when it throws:
    // they refer to this object.
    boost::capy::task<bool> run()
    {
        bool cancelled = false;
        std::exception_ptr failure;
        try {
            core_.start(now());
            for (;;) {
                wake_.clear();
                perform_actions();
                if (core_.done()) {
                    break;
                }
                if (!events_.empty()) {
                    deliver_events();
                    continue;
                }
                const std::optional<core::time_point> deadline = core_.deadline();
                BOOST_ASSERT(deadline.has_value()); // an unfinished core always has one
                if (!deadline.has_value()) {
                    core_.cancel();
                    continue;
                }
                auto [ec] = co_await boost::corosio::timeout(wake_.wait(), *deadline);
                if (ec == boost::capy::cond::timeout) {
                    core_.on_timeout(now());
                } else if (ec == boost::capy::cond::canceled) {
                    cancelled = true;
                    core_.cancel();
                }
            }
            finished_at_ = now();
            perform_actions();
        } catch (...) {
            failure = std::current_exception();
        }
        stop_.request_stop();
        for (auto& c : channels_) {
            close(*c.second);
        }
        // Waits with a stop token of its own: the caller's may be stopped.
        co_await boost::capy::run(std::stop_token())(wait_for_channels());
        if (failure) {
            std::rethrow_exception(failure);
        }
        co_return cancelled;
    }

    const Core& core() const noexcept { return core_; }

    // From the last send to `server` over that transport to the end.
    std::chrono::steady_clock::duration round_trip(const endpoint& server, bool tcp) const
    {
        const boost::corosio::endpoint target = to_corosio(server);
        std::optional<core::time_point> last;
        for (const auto& entry : channels_) {
            const channel& c = *entry.second;
            if (c.server == target && c.is_tcp == tcp && c.last_send.has_value() &&
                (!last.has_value() || *c.last_send > *last)) {
                last = c.last_send;
            }
        }
        return last.has_value() ? finished_at_ - *last : std::chrono::steady_clock::duration();
    }

private:
    enum class event_kind { datagram, stream, error };

    struct event {
        event_kind kind = event_kind::error;
        core::channel_id channel = 0;
        std::vector<unsigned char> bytes;
        std::error_code ec;
        bool cut = false; // a datagram that filled the receive buffer
    };

    struct channel {
        explicit channel(boost::corosio::io_context& ioc)
            : udp(ioc)
            , tcp(ioc)
        {}

        core::channel_id id = 0;
        bool is_tcp = false;
        bool open = true;
        bool connected = false;
        bool writing = false;
        boost::corosio::endpoint server;
        boost::corosio::udp_socket udp;
        boost::corosio::tcp_socket tcp;
        boost::capy::async_event ready; // set once connected, or once failed
        std::deque<boost::span<const unsigned char>> pending;
        std::vector<unsigned char> buffer;
        std::optional<core::time_point> last_send;
    };

    static core::time_point now() { return core::clock_type::now(); }

    void perform_actions()
    {
        while (auto a = core_.next_action()) {
            switch (a->type) {
            case core::action_type::open_udp:
            case core::action_type::open_tcp: {
                auto c = std::make_unique<channel>(ioc_);
                c->id = a->channel;
                c->is_tcp = a->type == core::action_type::open_tcp;
                c->server = to_corosio(a->server);
                // UDP: one byte past the largest reply asked for, so that a
                // datagram that fills the buffer is known to be possibly cut.
                c->buffer.resize(c->is_tcp ? 4096 : udp_buffer_size_ + 1);
                channel& ref = *c;
                channels_[a->channel] = std::move(c);
                spawn(connect_and_read(ref));
                break;
            }
            case core::action_type::send: {
                auto it = channels_.find(a->channel);
                if (it == channels_.end() || !it->second->open) {
                    break;
                }
                channel& c = *it->second;
                c.pending.push_back(a->data);
                c.last_send = now();
                if (!c.writing) {
                    c.writing = true;
                    spawn(write_pending(c));
                }
                break;
            }
            case core::action_type::close: {
                auto it = channels_.find(a->channel);
                if (it != channels_.end()) {
                    close(*it->second);
                }
                break;
            }
            case core::action_type::done:
                break;
            }
        }
    }

    void deliver_events()
    {
        std::deque<event> batch;
        batch.swap(events_);
        for (const event& e : batch) {
            switch (e.kind) {
            case event_kind::datagram:
                core_.on_datagram(now(), e.channel, e.bytes, e.cut);
                break;
            case event_kind::stream:
                core_.on_stream_data(now(), e.channel, e.bytes);
                break;
            case event_kind::error:
                core_.on_error(now(), e.channel, boost::system::error_code(e.ec));
                break;
            }
        }
    }

    void push(event e)
    {
        events_.push_back(std::move(e));
        wake_.set();
    }

    void push_error(const channel& c, std::error_code ec)
    {
        event e;
        e.kind = event_kind::error;
        e.channel = c.id;
        e.ec = ec;
        push(std::move(e));
    }

    void close(channel& c)
    {
        if (!c.open) {
            return;
        }
        c.open = false;
        c.udp.close();
        c.tcp.close();
        c.ready.set();
    }

    template <class Task>
    void spawn(Task t)
    {
        ++running_;
        boost::capy::run_async(strand_, stop_.get_token())(std::move(t));
    }

    void finished() noexcept
    {
        if (--running_ == 0) {
            idle_.set();
        }
    }

    boost::capy::task<> wait_for_channels()
    {
        while (running_ > 0) {
            idle_.clear();
            (void)co_await idle_.wait();
        }
    }

    boost::capy::task<> connect_and_read(channel& c)
    {
        std::error_code ec;
        if (c.is_tcp) {
            std::tie(ec) = co_await c.tcp.connect(c.server);
        } else {
            // A connected UDP socket receives only from its server, and
            // reports ICMP port unreachable on the next receive.
            std::tie(ec) = co_await c.udp.connect(c.server);
        }
        if (!c.open) {
            finished();
            co_return;
        }
        if (ec) {
            push_error(c, ec);
            c.ready.set();
            finished();
            co_return;
        }
        c.connected = true;
        c.ready.set();
        for (;;) {
            std::size_t n = 0;
            if (c.is_tcp) {
                std::tie(ec, n) = co_await c.tcp.read_some(
                    boost::capy::mutable_buffer(c.buffer.data(), c.buffer.size()));
            } else {
                std::tie(ec, n) = co_await c.udp.recv(
                    boost::capy::mutable_buffer(c.buffer.data(), c.buffer.size()));
            }
            if (!c.open) {
                break;
            }
            // Windows reports a datagram larger than the buffer; elsewhere it
            // arrives cut to the buffer's size.
            const bool too_large = !c.is_tcp && ec == std::errc::message_size;
            if (ec && !too_large) {
                push_error(c, ec); // the end of a TCP stream included
                break;
            }
            if (too_large) {
                n = c.buffer.size();
            }
            event e;
            e.kind = c.is_tcp ? event_kind::stream : event_kind::datagram;
            e.channel = c.id;
            e.cut = !c.is_tcp && n == c.buffer.size();
            e.bytes.assign(c.buffer.begin(), c.buffer.begin() + static_cast<std::ptrdiff_t>(n));
            push(std::move(e));
        }
        finished();
    }

    boost::capy::task<> write_pending(channel& c)
    {
        (void)co_await c.ready.wait();
        while (c.open && c.connected && !c.pending.empty()) {
            const boost::span<const unsigned char> data = c.pending.front();
            std::error_code ec;
            const boost::capy::const_buffer buffer(data.data(), data.size());
            if (c.is_tcp) {
                std::tie(ec, std::ignore) = co_await boost::capy::write(c.tcp, buffer);
            } else {
                std::tie(ec, std::ignore) = co_await c.udp.send(buffer);
            }
            if (!c.open) {
                break;
            }
            if (ec) {
                push_error(c, ec);
                break;
            }
            c.pending.pop_front();
        }
        c.writing = false;
        finished();
    }

    boost::corosio::io_context& ioc_;
    Strand strand_;
    Core core_;
    std::size_t udp_buffer_size_;
    std::map<core::channel_id, std::unique_ptr<channel>> channels_;
    std::deque<event> events_;
    boost::capy::async_event wake_;
    boost::capy::async_event idle_;
    std::stop_source stop_;
    int running_ = 0;
    core::time_point finished_at_{};
};

} // namespace detail

/** An asynchronous DNS stub resolver for Boost.Corosio.

    The same resolution policy and core as @ref basic_resolver, driven by
    Corosio's coroutines: `co_await r.lookup(host)` yields `[ec, result]`.
    Cancellation follows Corosio: the awaiting coroutine's stop token ends
    the operation at once, with an error that compares equal to
    `boost::capy::cond::canceled`. Each operation runs on a strand of its
    own, so the `io_context` may run on several threads.

    @par Example
    @code
    capy::task<> run(corosio::io_context& ioc)
    {
        boost::dns::corosio_resolver r(ioc);
        auto [ec, result] = co_await r.lookup("www.boost.org");
        if (!ec)
            for (auto& a : result.addresses)
                std::cout << a << '\n';
    }
    @endcode
*/
class corosio_resolver {
public:
    /// A resolver using the system's configuration (@ref system_config).
    explicit corosio_resolver(boost::corosio::io_context& ioc)
        : corosio_resolver(ioc, system_config())
    {}

    /// A resolver using `c`.
    corosio_resolver(boost::corosio::io_context& ioc, config c)
        : ioc_(ioc)
        , config_(std::move(c))
    {}

    /// The configuration later operations use.
    const config& get_config() const noexcept { return config_; }

    /// Replaces the configuration; operations in flight keep theirs.
    void set_config(config c) { config_ = std::move(c); }

    /// Gives the resolver a cache (see @ref basic_resolver::set_cache); null for none.
    void set_cache(std::shared_ptr<dns::cache> c) { cache_ = std::move(c); }

    /** The addresses of a host: a literal, the hosts file, then the
        nameservers with the search list, A and AAAA together. See
        @ref core::lookup for the errors.
    */
    boost::capy::task<boost::capy::results<lookup_result>>
    lookup(std::string host, lookup_options options = {})
    {
        std::shared_ptr<dns::cache> keep = cache_;
        core::lookup l(config_, std::move(host), options, &detail::random_id, next_server(),
                       keep.get());
        auto [ec, cancelled, op] = co_await drive(std::move(l));
        if (ec) {
            co_return {ec, lookup_result()};
        }
        co_return {std::error_code(), op->core().result()};
    }

    /** One question, for the name as given, as `res_query` asks it. With
        `error::name_not_found` and `error::no_data` the response holds the
        server's reply.
    */
    boost::capy::task<boost::capy::results<response>> query(question q,
                                                            core::query_settings settings = {})
    {
        settings.first_server = next_server();
        settings.channel_tag = 0;
        std::shared_ptr<dns::cache> keep = cache_;
        settings.cache = keep.get();
        const std::vector<endpoint> servers = config_.nameservers;
        core::query qy(config_, std::move(q), detail::random_id(), settings);
        auto [ec, cancelled, op] = co_await drive(std::move(qy));
        const core::query_result& r = op->core().result();
        if (cancelled || r.message.empty()) {
            co_return {ec, response()};
        }
        if (r.from_cache) {
            co_return {ec, response(r.message, endpoint(), false, {}, true)};
        }
        const endpoint server = servers.at(r.server);
        co_return {ec, response(r.message, server, r.tcp, op->round_trip(server, r.tcp))};
    }

    /// The records of `type` at `name`, class IN.
    boost::capy::task<boost::capy::results<response>> query(std::string name, rr_type type)
    {
        question q;
        q.name = std::move(name);
        q.type = type;
        return query(std::move(q));
    }

private:
    using strand_type = boost::capy::strand<boost::corosio::io_context::executor_type>;

    template <class Core>
    using operation = detail::corosio_operation<Core, strand_type>;

    template <class Core>
    struct outcome {
        std::error_code ec;
        bool cancelled = false;
        std::unique_ptr<operation<Core>> op;
    };

    template <class Core>
    boost::capy::task<outcome<Core>> drive(Core c)
    {
        strand_type strand(ioc_.get_executor());
        auto op = std::make_unique<operation<Core>>(ioc_, strand, std::move(c),
                                                    udp_buffer_size());
        const bool cancelled = co_await boost::capy::run(strand)(op->run());
        outcome<Core> out;
        out.cancelled = cancelled;
        if (cancelled) {
            out.ec = boost::capy::error::canceled;
        } else if constexpr (std::is_same_v<Core, core::lookup>) {
            out.ec = op->core().error();
        } else {
            out.ec = op->core().result().error;
        }
        out.op = std::move(op);
        co_return out;
    }

    std::size_t next_server() noexcept { return config_.rotate ? rotation_++ : 0; }

    std::size_t udp_buffer_size() const noexcept
    {
        return std::max<std::size_t>(std::min<std::size_t>(config_.udp_payload, max_message_size),
                                     512);
    }

    boost::corosio::io_context& ioc_;
    config config_;
    std::shared_ptr<dns::cache> cache_;
    std::size_t rotation_ = 0;
};

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_COROSIO_RESOLVER_HPP
