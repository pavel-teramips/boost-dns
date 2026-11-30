//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// An in-process nameserver on 127.0.0.1, UDP and TCP on one port, whose
// every reply is scripted by the test: silent, slow, truncated, an error
// code, or records.

#ifndef BOOST_DNS_TEST_FAKE_SERVER_HPP
#define BOOST_DNS_TEST_FAKE_SERVER_HPP

#include <boost/dns/detail/wire.hpp>
#include <boost/dns/encoder.hpp>
#include <boost/dns/endpoint.hpp>
#include <boost/dns/message.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/read.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>
#include <boost/asio/write.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <vector>

namespace test {

namespace asio = boost::asio;

// What the server does with one query.
struct scripted_reply {
    bool silent = false;
    std::chrono::milliseconds delay{0};
    std::vector<unsigned char> bytes;
};

class fake_server {
public:
    // Called for every query received; `tcp` says how it came.
    using script = std::function<scripted_reply(const boost::dns::message_view& query, bool tcp)>;

    fake_server(asio::io_context& ioc, script s)
        : strand_(asio::make_strand(ioc))
        , udp_(strand_, asio::ip::udp::endpoint(asio::ip::make_address("127.0.0.1"), 0))
        , acceptor_(strand_)
        , script_(std::move(s))
    {
        const asio::ip::tcp::endpoint tcp_end(asio::ip::make_address("127.0.0.1"),
                                              udp_.local_endpoint().port());
        acceptor_.open(tcp_end.protocol());
        acceptor_.set_option(asio::socket_base::reuse_address(true));
        acceptor_.bind(tcp_end);
        acceptor_.listen();
        receive();
        accept();
    }

    boost::dns::endpoint endpoint() const
    {
        boost::dns::endpoint e;
        e.address = asio::ip::make_address("127.0.0.1");
        e.port = udp_.local_endpoint().port();
        return e;
    }

    void stop()
    {
        asio::post(strand_, [this] {
            boost::system::error_code ignored;
            udp_.close(ignored);
            acceptor_.close(ignored);
        });
    }

    std::atomic<int> udp_queries{0};
    std::atomic<int> tcp_queries{0};

private:
    void receive()
    {
        udp_.async_receive_from(asio::buffer(buffer_), sender_,
                                [this](const boost::system::error_code& ec, std::size_t n) {
                                    if (ec) {
                                        return;
                                    }
                                    ++udp_queries;
                                    answer_udp(std::vector<unsigned char>(buffer_, buffer_ + n), sender_);
                                    receive();
                                });
    }

    void answer_udp(const std::vector<unsigned char>& query, const asio::ip::udp::endpoint& to)
    {
        auto view = boost::dns::message_view::parse(query);
        if (view.has_error()) {
            return;
        }
        scripted_reply r = script_(*view, false);
        if (r.silent) {
            return;
        }
        auto bytes = std::make_shared<std::vector<unsigned char>>(std::move(r.bytes));
        auto timer = std::make_shared<asio::steady_timer>(strand_, r.delay);
        timer->async_wait([this, bytes, timer, to](const boost::system::error_code&) {
            udp_.async_send_to(asio::buffer(*bytes), to,
                               [bytes](const boost::system::error_code&, std::size_t) {});
        });
    }

    void accept()
    {
        acceptor_.async_accept(strand_, [this](const boost::system::error_code& ec,
                                               asio::ip::tcp::socket s) {
            if (ec) {
                return;
            }
            serve(std::make_shared<asio::ip::tcp::socket>(std::move(s)));
            accept();
        });
    }

    void serve(std::shared_ptr<asio::ip::tcp::socket> s)
    {
        auto length = std::make_shared<std::array<unsigned char, 2>>();
        asio::async_read(*s, asio::buffer(*length), [this, s, length](const boost::system::error_code& ec, std::size_t) {
            if (ec) {
                return;
            }
            auto message = std::make_shared<std::vector<unsigned char>>(
                boost::dns::detail::read_u16(length->data()));
            asio::async_read(*s, asio::buffer(*message), [this, s, message](const boost::system::error_code& ec2, std::size_t) {
                if (ec2) {
                    return;
                }
                ++tcp_queries;
                auto view = boost::dns::message_view::parse(*message);
                if (view.has_error()) {
                    return;
                }
                scripted_reply r = script_(*view, true);
                if (r.silent) {
                    serve(s);
                    return;
                }
                auto out = std::make_shared<std::vector<unsigned char>>();
                boost::dns::detail::append_u16(*out, static_cast<std::uint16_t>(r.bytes.size()));
                out->insert(out->end(), r.bytes.begin(), r.bytes.end());
                asio::async_write(*s, asio::buffer(*out), [this, s, out](const boost::system::error_code& ec3, std::size_t) {
                    if (!ec3) {
                        serve(s);
                    }
                });
            });
        });
    }

    asio::strand<asio::io_context::executor_type> strand_;
    asio::ip::udp::socket udp_;
    asio::ip::tcp::acceptor acceptor_;
    script script_;
    unsigned char buffer_[65536];
    asio::ip::udp::endpoint sender_;
};

// A reply to `query`: its ID and question, QR and RA, `rc`, then `fill`.
template <class F>
std::vector<unsigned char> reply_to(const boost::dns::message_view& query, boost::dns::rcode rc,
                                    F fill, bool truncated = false)
{
    boost::dns::header h;
    h.id = query.header().id;
    h.response = true;
    h.recursion_desired = query.header().recursion_desired;
    h.recursion_available = true;
    h.truncated = truncated;
    h.response_code = rc;
    boost::dns::encoder e(h);
    e.question((*query.questions().begin()).to_question());
    fill(e);
    return *e.finish();
}

inline std::vector<unsigned char> reply_to(const boost::dns::message_view& query,
                                           boost::dns::rcode rc)
{
    return reply_to(query, rc, [](boost::dns::encoder&) {});
}

} // namespace test

#endif // BOOST_DNS_TEST_FAKE_SERVER_HPP
