//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// A scripted driver for the sans-I/O core: it performs no I/O, records what
// the core asks for, checks the rules every real driver relies on, and
// builds the replies a test feeds back.

#ifndef BOOST_DNS_TEST_CORE_HARNESS_HPP
#define BOOST_DNS_TEST_CORE_HARNESS_HPP

#include <boost/dns/config.hpp>
#include <boost/dns/core/action.hpp>
#include <boost/dns/detail/wire.hpp>
#include <boost/dns/encoder.hpp>
#include <boost/dns/message.hpp>
#include <boost/dns/rdata.hpp>

#include <boost/asio/ip/address.hpp>
#include <boost/core/lightweight_test.hpp>
#include <boost/core/span.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace test {

namespace dns = boost::dns;
namespace core = boost::dns::core;
namespace ip = boost::asio::ip;
using namespace std::chrono_literals;

const core::time_point t0{};

inline dns::endpoint server(int n)
{
    dns::endpoint e;
    e.address = ip::make_address("192.0.2." + std::to_string(n));
    return e;
}

// Servers 192.0.2.1 to 192.0.2.<count>, glibc's defaults otherwise.
inline dns::config servers(int count)
{
    dns::config c;
    for (int i = 1; i <= count; ++i) {
        c.nameservers.push_back(server(i));
    }
    return c;
}

inline boost::span<const unsigned char> bytes(const std::vector<unsigned char>& v)
{
    return boost::span<const unsigned char>(v.data(), v.size());
}

// What the core sent: the message without the TCP length prefix.
struct sent_message {
    core::channel_id channel = 0;
    dns::endpoint server;
    bool tcp = false;
    std::vector<unsigned char> message;

    std::uint16_t id() const { return dns::detail::read_u16(message.data()); }

    dns::question question() const
    {
        auto view = dns::message_view::parse(bytes(message));
        return (*view->questions().begin()).to_question();
    }

    bool has_opt() const { return dns::message_view::parse(bytes(message))->opt().has_value(); }
};

template <class Core>
class driver {
public:
    explicit driver(Core& c) : core_(c) {}

    struct channel_info {
        dns::endpoint server;
        bool tcp = false;
        bool open = true;
    };

    // Pulls every pending action and checks it: a channel is opened once and
    // only used while open, nothing follows `done`, and an unfinished core
    // always has a deadline (else a driver would wait forever).
    void drain()
    {
        while (auto a = core_.next_action()) {
            BOOST_TEST(!done);
            switch (a->type) {
            case core::action_type::open_udp:
            case core::action_type::open_tcp: {
                BOOST_TEST(a->channel != 0);
                BOOST_TEST(channels.count(a->channel) == 0);
                channel_info info;
                info.server = a->server;
                info.tcp = a->type == core::action_type::open_tcp;
                channels[a->channel] = info;
                opened.push_back(a->channel);
                break;
            }
            case core::action_type::send: {
                auto it = channels.find(a->channel);
                BOOST_TEST(it != channels.end() && it->second.open);
                if (it == channels.end()) {
                    break;
                }
                sent_message m;
                m.channel = a->channel;
                m.server = it->second.server;
                m.tcp = it->second.tcp;
                m.message.assign(a->data.begin(), a->data.end());
                if (m.tcp) {
                    BOOST_TEST(m.message.size() >= 2);
                    BOOST_TEST_EQ(dns::detail::read_u16(m.message.data()) + 2u, m.message.size());
                    m.message.erase(m.message.begin(), m.message.begin() + 2);
                }
                sends_.push_back(m);
                break;
            }
            case core::action_type::close: {
                auto it = channels.find(a->channel);
                BOOST_TEST(it != channels.end() && it->second.open);
                if (it != channels.end()) {
                    it->second.open = false;
                }
                closed.push_back(a->channel);
                break;
            }
            case core::action_type::done:
                done = true;
                break;
            }
        }
        BOOST_TEST_EQ(done, core_.done());
        if (!core_.done()) {
            BOOST_TEST(core_.deadline().has_value());
        }
        if (core_.done()) {
            BOOST_TEST(!core_.deadline().has_value());
            BOOST_TEST_EQ(open_count(), 0u);
        }
    }

    // The messages sent since the last call.
    std::vector<sent_message> take()
    {
        std::vector<sent_message> out;
        out.swap(sends_);
        return out;
    }

    std::size_t open_count() const
    {
        std::size_t n = 0;
        for (const auto& c : channels) {
            n += c.second.open ? 1 : 0;
        }
        return n;
    }

    std::map<core::channel_id, channel_info> channels;
    std::vector<core::channel_id> opened;
    std::vector<core::channel_id> closed;
    bool done = false;

private:
    Core& core_;
    std::vector<sent_message> sends_;
};

// A reply to `q`: its ID and question, QR and RA set, then whatever `fill`
// adds. The header's four response-code bits carry `rc`.
template <class F>
std::vector<unsigned char> reply(const sent_message& q, dns::rcode rc, F fill, bool truncated = false)
{
    dns::header h;
    h.id = q.id();
    h.response = true;
    h.recursion_desired = true;
    h.recursion_available = true;
    h.truncated = truncated;
    h.response_code = static_cast<dns::rcode>(static_cast<unsigned>(rc) & 0x0Fu);
    dns::encoder e(h);
    e.question(q.question());
    fill(e);
    return *e.finish();
}

inline std::vector<unsigned char> reply(const sent_message& q, dns::rcode rc)
{
    return reply(q, rc, [](dns::encoder&) {});
}

inline std::vector<unsigned char> truncated_reply(const sent_message& q)
{
    return reply(q, dns::rcode::noerror, [](dns::encoder&) {}, true);
}

inline dns::a v4(const char* text)
{
    dns::a r;
    r.address = ip::make_address_v4(text);
    return r;
}

inline dns::aaaa v6(const char* text)
{
    dns::aaaa r;
    r.address = ip::make_address_v6(text);
    return r;
}

inline std::vector<unsigned char> framed(const std::vector<unsigned char>& message)
{
    std::vector<unsigned char> out;
    dns::detail::append_u16(out, static_cast<std::uint16_t>(message.size()));
    out.insert(out.end(), message.begin(), message.end());
    return out;
}

} // namespace test

#endif // BOOST_DNS_TEST_CORE_HARNESS_HPP
