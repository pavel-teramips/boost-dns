//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_DETAIL_ASIO_DRIVER_HPP
#define BOOST_DNS_DETAIL_ASIO_DRIVER_HPP

#include <boost/dns/core/action.hpp>
#include <boost/dns/detail/config.hpp>
#include <boost/dns/endpoint.hpp>

#include <boost/asio/basic_datagram_socket.hpp>
#include <boost/asio/basic_stream_socket.hpp>
#include <boost/asio/basic_waitable_timer.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/asio/error.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/write.hpp>
#include <boost/core/span.hpp>
#include <boost/system/error_code.hpp>

#include <chrono>
#include <cstddef>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace boost {
namespace dns {
namespace detail {

// What a resolver needs from an operation in flight, whatever its type.
class operation_base {
public:
    virtual ~operation_base() = default;

    // Cancels the operation from outside its strand: the resolver's cancel()
    // or destructor, or a cancellation slot.
    virtual void cancel_from_outside() = 0;
};

/** Runs a core::query or core::lookup on Asio: performs its actions with
    sockets and one timer, all bound to a strand of their own so that a
    multi-threaded io_context never runs two of its handlers at once, and
    feeds the completions back. A derived class delivers the result.
*/
template <class Core, class Executor>
class asio_driver : public operation_base,
                    public std::enable_shared_from_this<asio_driver<Core, Executor>> {
public:
    using strand_type = boost::asio::strand<Executor>;
    using udp_socket = boost::asio::basic_datagram_socket<boost::asio::ip::udp, strand_type>;
    using tcp_socket = boost::asio::basic_stream_socket<boost::asio::ip::tcp, strand_type>;
    using timer_type =
        boost::asio::basic_waitable_timer<std::chrono::steady_clock,
                                          boost::asio::wait_traits<std::chrono::steady_clock>,
                                          strand_type>;

    asio_driver(const Executor& ex, Core core, std::size_t udp_buffer_size)
        : strand_(boost::asio::make_strand(ex))
        , timer_(strand_)
        , core_(std::move(core))
        , udp_buffer_size_(udp_buffer_size)
    {}

    // Starts the core on the strand: never inside the initiating function.
    void launch()
    {
        auto self = this->shared_from_this();
        boost::asio::post(strand_, [self] {
            self->core_.start(now());
            self->pump();
        });
    }

    void cancel_from_outside() override
    {
        auto self = this->shared_from_this();
        boost::asio::post(strand_, [self] {
            if (!self->completed_) {
                self->core_.cancel();
                self->pump();
            }
        });
    }

protected:
    // Called once, on the strand, when the core is done.
    virtual void on_done() = 0;

    const Core& core() const noexcept { return core_; }

    // The round-trip time to the server that answered, from the last send
    // on a channel to it over that transport.
    std::chrono::steady_clock::duration round_trip(const endpoint& server, bool tcp) const
    {
        std::optional<core::time_point> last;
        for (const auto& entry : channels_) {
            const channel& c = *entry.second;
            if (c.server == server && c.is_tcp == tcp && c.last_send.has_value() &&
                (!last.has_value() || *c.last_send > *last)) {
                last = c.last_send;
            }
        }
        return last.has_value() ? finished_at_ - *last : std::chrono::steady_clock::duration();
    }

private:
    struct channel {
        endpoint server;
        bool is_tcp = false;
        bool open = true;
        bool connected = false;
        bool writing = false;
        std::optional<udp_socket> udp;
        std::optional<tcp_socket> tcp;
        std::vector<unsigned char> buffer;
        std::deque<boost::span<const unsigned char>> pending;
        std::optional<core::time_point> last_send;
    };

    static core::time_point now() { return core::clock_type::now(); }

    channel* find(core::channel_id id)
    {
        auto it = channels_.find(id);
        return (it == channels_.end() || !it->second->open) ? nullptr : it->second.get();
    }

    void pump()
    {
        while (auto a = core_.next_action()) {
            switch (a->type) {
            case core::action_type::open_udp:
                open_udp(*a);
                break;
            case core::action_type::open_tcp:
                open_tcp(*a);
                break;
            case core::action_type::send:
                send(*a);
                break;
            case core::action_type::close:
                close(a->channel);
                break;
            case core::action_type::done:
                break;
            }
        }
        if (core_.done()) {
            if (!completed_) {
                completed_ = true;
                finished_at_ = now();
                timer_.cancel();
                for (auto& entry : channels_) {
                    close(entry.first);
                }
                on_done();
            }
            return;
        }
        arm_timer();
    }

    void open_udp(const core::action& a)
    {
        auto c = std::make_unique<channel>();
        c->server = a.server;
        // One byte past the largest reply asked for: a datagram that fills
        // the buffer may have been cut short.
        c->buffer.resize(udp_buffer_size_ + 1);
        c->udp.emplace(strand_);
        const boost::asio::ip::udp::endpoint peer(a.server.address, a.server.port);
        boost::system::error_code ec;
        c->udp->open(peer.protocol(), ec);
        if (!ec) {
            // A connected UDP socket receives only from its server, and
            // reports ICMP port unreachable as an error on the next receive.
            c->udp->connect(peer, ec);
        }
        const core::channel_id id = a.channel;
        channels_[id] = std::move(c);
        if (ec) {
            fail_later(id, ec);
            return;
        }
        receive(id);
    }

    void open_tcp(const core::action& a)
    {
        auto c = std::make_unique<channel>();
        c->server = a.server;
        c->is_tcp = true;
        c->buffer.resize(4096);
        c->tcp.emplace(strand_);
        const core::channel_id id = a.channel;
        const boost::asio::ip::tcp::endpoint peer(a.server.address, a.server.port);
        channel& ref = *c;
        channels_[id] = std::move(c);
        auto self = this->shared_from_this();
        ref.tcp->async_connect(peer, [self, id](const boost::system::error_code& ec) {
            channel* ch = self->find(id);
            if (ch == nullptr) {
                return;
            }
            if (ec) {
                self->fail(id, ec);
                return;
            }
            ch->connected = true;
            self->write_next(id);
            self->read(id);
        });
    }

    void send(const core::action& a)
    {
        channel* c = find(a.channel);
        if (c == nullptr) {
            return;
        }
        c->last_send = now();
        if (c->is_tcp) {
            c->pending.push_back(a.data);
            if (c->connected && !c->writing) {
                write_next(a.channel);
            }
            return;
        }
        auto self = this->shared_from_this();
        const core::channel_id id = a.channel;
        // The bytes belong to the core, which lives as long as this driver.
        c->udp->async_send(boost::asio::buffer(a.data.data(), a.data.size()),
                           [self, id](const boost::system::error_code& ec, std::size_t) {
                               if (ec && self->find(id) != nullptr) {
                                   self->fail(id, ec);
                               }
                           });
    }

    void receive(core::channel_id id)
    {
        channel* c = find(id);
        if (c == nullptr) {
            return;
        }
        auto self = this->shared_from_this();
        c->udp->async_receive(
            boost::asio::buffer(c->buffer),
            [self, id](const boost::system::error_code& ec, std::size_t n) {
                channel* ch = self->find(id);
                if (ch == nullptr) {
                    return;
                }
                // Windows reports a datagram larger than the buffer; elsewhere
                // it arrives cut to the buffer's size.
                const bool too_large = ec == boost::asio::error::message_size;
                if (ec && !too_large) {
                    self->fail(id, ec);
                    return;
                }
                if (too_large) {
                    n = ch->buffer.size();
                }
                self->core_.on_datagram(now(), id,
                                        boost::span<const unsigned char>(ch->buffer.data(), n),
                                        n == ch->buffer.size());
                self->pump();
                self->receive(id);
            });
    }

    void write_next(core::channel_id id)
    {
        channel* c = find(id);
        if (c == nullptr) {
            return;
        }
        if (c->pending.empty()) {
            c->writing = false;
            return;
        }
        c->writing = true;
        const boost::span<const unsigned char> data = c->pending.front();
        auto self = this->shared_from_this();
        boost::asio::async_write(*c->tcp, boost::asio::buffer(data.data(), data.size()),
                                 [self, id](const boost::system::error_code& ec, std::size_t) {
                                     channel* ch = self->find(id);
                                     if (ch == nullptr) {
                                         return;
                                     }
                                     if (ec) {
                                         self->fail(id, ec);
                                         return;
                                     }
                                     ch->pending.pop_front();
                                     self->write_next(id);
                                 });
    }

    void read(core::channel_id id)
    {
        channel* c = find(id);
        if (c == nullptr) {
            return;
        }
        auto self = this->shared_from_this();
        c->tcp->async_read_some(
            boost::asio::buffer(c->buffer),
            [self, id](const boost::system::error_code& ec, std::size_t n) {
                channel* ch = self->find(id);
                if (ch == nullptr) {
                    return;
                }
                if (ec) {
                    self->fail(id, ec); // the end of the stream included
                    return;
                }
                self->core_.on_stream_data(now(), id,
                                           boost::span<const unsigned char>(ch->buffer.data(), n));
                self->pump();
                self->read(id);
            });
    }

    void fail(core::channel_id id, const boost::system::error_code& ec)
    {
        if (completed_) {
            return;
        }
        core_.on_error(now(), id, ec);
        pump();
    }

    // An error found while performing an action: delivered after the actions
    // already pulled, as a completion would be.
    void fail_later(core::channel_id id, const boost::system::error_code& ec)
    {
        auto self = this->shared_from_this();
        boost::asio::post(strand_, [self, id, ec] {
            if (self->find(id) != nullptr) {
                self->fail(id, ec);
            }
        });
    }

    void close(core::channel_id id)
    {
        auto it = channels_.find(id);
        if (it == channels_.end() || !it->second->open) {
            return;
        }
        channel& c = *it->second;
        c.open = false;
        boost::system::error_code ignored;
        if (c.udp.has_value()) {
            c.udp->close(ignored);
        }
        if (c.tcp.has_value()) {
            c.tcp->close(ignored);
        }
        // The socket objects stay until the driver goes: their cancelled
        // handlers may still be queued.
    }

    void arm_timer()
    {
        const std::optional<core::time_point> deadline = core_.deadline();
        if (deadline == armed_) {
            return;
        }
        armed_ = deadline;
        if (!deadline.has_value()) {
            timer_.cancel();
            return;
        }
        timer_.expires_at(*deadline);
        auto self = this->shared_from_this();
        timer_.async_wait([self](const boost::system::error_code& ec) {
            if (ec || self->completed_) {
                return;
            }
            self->armed_.reset();
            self->core_.on_timeout(now());
            self->pump();
        });
    }

    strand_type strand_;
    timer_type timer_;
    Core core_;
    std::size_t udp_buffer_size_;
    std::map<core::channel_id, std::unique_ptr<channel>> channels_;
    std::optional<core::time_point> armed_;
    core::time_point finished_at_{};
    bool completed_ = false;
};

} // namespace detail
} // namespace dns
} // namespace boost

#endif // BOOST_DNS_DETAIL_ASIO_DRIVER_HPP
