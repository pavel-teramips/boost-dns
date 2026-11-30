//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// The Asio resolver against in-process nameservers: answers, failover,
// truncation, cancellation in its three forms, completion tokens, and many
// lookups on a multi-threaded io_context.

#include <boost/dns/cache.hpp>
#include <boost/dns/error.hpp>
#include <boost/dns/rdata.hpp>
#include <boost/dns/resolver.hpp>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_future.hpp>
#include <boost/core/lightweight_test.hpp>

#include "fake_server.hpp"

#include <atomic>
#include <chrono>
#include <future>
#include <string>
#include <thread>
#include <vector>

namespace dns = boost::dns;
namespace asio = boost::asio;
using namespace std::chrono_literals;
using test::fake_server;
using test::reply_to;
using test::scripted_reply;

namespace {

// Answers A and AAAA for any name except a few with scripted behaviour:
//   nx.*     NXDOMAIN
//   big.*    truncated over UDP, the full answer over TCP
//   slow.*   after 300 ms
//   mx.*     MX records
scripted_reply standard_script(const dns::message_view& query, bool)
{
    scripted_reply r;
    const dns::question q = (*query.questions().begin()).to_question();
    const auto starts = [&](const char* prefix) { return q.name.rfind(prefix, 0) == 0; };
    if (starts("nx.")) {
        r.bytes = reply_to(query, dns::rcode::nxdomain);
        return r;
    }
    if (starts("slow.")) {
        r.delay = 300ms;
    }
    if (starts("mx.")) {
        r.bytes = reply_to(query, dns::rcode::noerror, [&](dns::encoder& e) {
            dns::mx m;
            m.preference = 10;
            m.exchange = "mail.example.com";
            e.answer(q.name, 60, m);
        });
        return r;
    }
    r.bytes = reply_to(query, dns::rcode::noerror, [&](dns::encoder& e) {
        if (q.type == dns::rr_type::a) {
            dns::a rec;
            rec.address = asio::ip::make_address_v4("192.0.2.80");
            e.answer(q.name, 60, rec);
        } else if (q.type == dns::rr_type::aaaa) {
            dns::aaaa rec;
            rec.address = asio::ip::make_address_v6("2001:db8::80");
            e.answer(q.name, 60, rec);
        }
    });
    return r;
}

scripted_reply truncating_script(const dns::message_view& query, bool tcp)
{
    if (!tcp) {
        scripted_reply r;
        r.bytes = reply_to(query, dns::rcode::noerror, [](dns::encoder&) {}, true);
        return r;
    }
    return standard_script(query, tcp);
}

dns::config config_for(std::initializer_list<dns::endpoint> servers)
{
    dns::config c;
    c.nameservers = servers;
    c.timeout = std::chrono::milliseconds(300);
    c.attempts = 2;
    return c;
}

// A UDP port nothing listens on: a query to it is refused by ICMP at once.
dns::endpoint closed_port()
{
    asio::io_context ioc;
    asio::ip::udp::socket s(ioc, asio::ip::udp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
    dns::endpoint e;
    e.address = asio::ip::make_address("127.0.0.1");
    e.port = s.local_endpoint().port();
    return e;
}

std::vector<std::string> strings(const std::vector<asio::ip::address>& v)
{
    std::vector<std::string> out;
    for (const auto& a : v) {
        out.push_back(a.to_string());
    }
    return out;
}

void test_lookup()
{
    asio::io_context ioc;
    fake_server server(ioc, standard_script);
    dns::resolver r(ioc, config_for({server.endpoint()}));
    bool called = false;
    r.async_lookup("www.example.com", [&](boost::system::error_code ec, dns::lookup_result res) {
        called = true;
        BOOST_TEST(!ec);
        BOOST_TEST(strings(res.addresses) ==
                   std::vector<std::string>({"2001:db8::80", "192.0.2.80"}));
        BOOST_TEST(res.source == dns::answer_source::dns);
        server.stop();
    });
    ioc.run();
    BOOST_TEST(called);
}

// The handler never runs inside the initiating call, even for a literal.
void test_never_inline()
{
    asio::io_context ioc;
    dns::resolver r(ioc, config_for({}));
    bool returned = false;
    bool called = false;
    r.async_lookup("192.0.2.1", [&](boost::system::error_code ec, dns::lookup_result res) {
        BOOST_TEST(returned);
        BOOST_TEST(!ec);
        BOOST_TEST(res.source == dns::answer_source::literal);
        called = true;
    });
    returned = true;
    ioc.run();
    BOOST_TEST(called);
}

// A refused port fails over at once, without waiting out the timeout.
void test_failover_refused()
{
    asio::io_context ioc;
    fake_server server(ioc, standard_script);
    dns::config c = config_for({closed_port(), server.endpoint()});
    c.timeout = std::chrono::seconds(5);
    dns::resolver r(ioc, c);
    const auto start = std::chrono::steady_clock::now();
    bool called = false;
    r.async_lookup("www.example.com", [&](boost::system::error_code ec, dns::lookup_result) {
        called = true;
        BOOST_TEST(!ec);
        BOOST_TEST(std::chrono::steady_clock::now() - start < 2s);
        server.stop();
    });
    ioc.run();
    BOOST_TEST(called);
}

// A silent server is waited for, then the next one answers.
void test_failover_silent()
{
    asio::io_context ioc;
    fake_server silent(ioc, [](const dns::message_view&, bool) {
        scripted_reply r;
        r.silent = true;
        return r;
    });
    fake_server server(ioc, standard_script);
    dns::resolver r(ioc, config_for({silent.endpoint(), server.endpoint()}));
    const auto start = std::chrono::steady_clock::now();
    bool called = false;
    r.async_lookup("www.example.com", [&](boost::system::error_code ec, dns::lookup_result) {
        called = true;
        BOOST_TEST(!ec);
        BOOST_TEST(std::chrono::steady_clock::now() - start >= 300ms);
        silent.stop();
        server.stop();
    });
    ioc.run();
    BOOST_TEST(called);
    BOOST_TEST(silent.udp_queries >= 2);
}

void test_truncation()
{
    asio::io_context ioc;
    fake_server server(ioc, truncating_script);
    dns::resolver r(ioc, config_for({server.endpoint()}));
    bool called = false;
    dns::question q;
    q.name = "big.example.com";
    q.type = dns::rr_type::a;
    r.async_query(q, {}, [&](boost::system::error_code ec, dns::response res) {
        called = true;
        BOOST_TEST(!ec);
        BOOST_TEST(res.tcp());
        BOOST_TEST(res.server() == server.endpoint());
        BOOST_TEST_EQ(res.message().answers().size(), 1u);
        server.stop();
    });
    ioc.run();
    BOOST_TEST(called);
    BOOST_TEST_EQ(server.tcp_queries.load(), 1);
}

void test_query()
{
    asio::io_context ioc;
    fake_server server(ioc, standard_script);
    dns::resolver r(ioc, config_for({server.endpoint()}));
    int calls = 0;
    r.async_query("mx.example.com", dns::rr_type::mx, [&](boost::system::error_code ec, dns::response res) {
        ++calls;
        BOOST_TEST(!ec);
        BOOST_TEST(!res.empty());
        BOOST_TEST(!res.tcp());
        auto mx = (*res.message().answers().begin()).as<dns::mx>();
        BOOST_TEST(mx.has_value());
        BOOST_TEST_EQ(mx->exchange, "mail.example.com");
        BOOST_TEST(res.round_trip() < 1s);
    });
    r.async_query("nx.example.com", dns::rr_type::a, [&](boost::system::error_code ec, dns::response res) {
        ++calls;
        BOOST_TEST(ec == dns::error::name_not_found);
        BOOST_TEST(!res.empty());
        BOOST_TEST(res.response_code() == dns::rcode::nxdomain);
    });
    asio::steady_timer done(ioc, 1s);
    done.async_wait([&](boost::system::error_code) { server.stop(); });
    ioc.run();
    BOOST_TEST_EQ(calls, 2);
}

// resolver::cancel(), a cancellation slot, and the destructor.
void test_cancellation()
{
    auto silent_script = [](const dns::message_view&, bool) {
        scripted_reply r;
        r.silent = true;
        return r;
    };
    {
        asio::io_context ioc;
        fake_server silent(ioc, silent_script);
        dns::config c = config_for({silent.endpoint()});
        c.timeout = std::chrono::seconds(30);
        dns::resolver r(ioc, c);
        bool called = false;
        r.async_lookup("www.example.com", [&](boost::system::error_code ec, dns::lookup_result) {
            called = true;
            BOOST_TEST(ec == asio::error::operation_aborted);
            silent.stop();
        });
        asio::steady_timer t(ioc, 50ms);
        t.async_wait([&](boost::system::error_code) { r.cancel(); });
        ioc.run_for(5s);
        BOOST_TEST(called);
    }
    {
        asio::io_context ioc;
        fake_server silent(ioc, silent_script);
        dns::config c = config_for({silent.endpoint()});
        c.timeout = std::chrono::seconds(30);
        dns::resolver r(ioc, c);
        asio::cancellation_signal signal;
        bool called = false;
        r.async_lookup("www.example.com",
                       asio::bind_cancellation_slot(signal.slot(), [&](boost::system::error_code ec,
                                                                       dns::lookup_result) {
                           called = true;
                           BOOST_TEST(ec == asio::error::operation_aborted);
                           silent.stop();
                       }));
        asio::steady_timer t(ioc, 50ms);
        t.async_wait([&](boost::system::error_code) { signal.emit(asio::cancellation_type::terminal); });
        ioc.run_for(5s);
        BOOST_TEST(called);
    }
    {
        asio::io_context ioc;
        fake_server silent(ioc, silent_script);
        dns::config c = config_for({silent.endpoint()});
        c.timeout = std::chrono::seconds(30);
        auto r = std::make_unique<dns::resolver>(ioc, c);
        bool called = false;
        r->async_lookup("www.example.com", [&](boost::system::error_code ec, dns::lookup_result) {
            called = true;
            BOOST_TEST(ec == asio::error::operation_aborted);
            silent.stop();
        });
        asio::post(ioc, [&] { r.reset(); });
        ioc.run_for(5s);
        BOOST_TEST(called);
    }
}

void test_future()
{
    asio::io_context ioc;
    fake_server server(ioc, standard_script);
    dns::resolver r(ioc, config_for({server.endpoint()}));
    std::future<dns::lookup_result> f = r.async_lookup("www.example.com", asio::use_future);
    std::thread runner([&] { ioc.run_for(5s); });
    BOOST_TEST_EQ(f.get().addresses.size(), 2u);
    server.stop();
    runner.join();
}

// Many lookups on four threads at once, across two servers with rotate.
void test_many_threads()
{
    asio::io_context ioc;
    fake_server a(ioc, standard_script);
    fake_server b(ioc, standard_script);
    dns::config c = config_for({a.endpoint(), b.endpoint()});
    c.rotate = true;
    dns::resolver r(ioc, c);
    std::atomic<int> ok{0};
    const int count = 200;
    for (int i = 0; i < count; ++i) {
        r.async_lookup("host" + std::to_string(i) + ".example.com",
                       [&](boost::system::error_code ec, dns::lookup_result res) {
                           if (!ec && res.addresses.size() == 2) {
                               ++ok;
                           }
                           if (ok == count) {
                               a.stop();
                               b.stop();
                           }
                       });
    }
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i) {
        threads.emplace_back([&] { ioc.run_for(10s); });
    }
    for (auto& t : threads) {
        t.join();
    }
    BOOST_TEST_EQ(ok.load(), count);
    BOOST_TEST(a.udp_queries > 0);
    BOOST_TEST(b.udp_queries > 0);
}

// A server that ignores the advertised size and sends a 2 KB datagram without
// TC: the reply is cut by the receive buffer, and the resolver asks over TCP.
void test_oversized_datagram()
{
    asio::io_context ioc;
    fake_server server(ioc, [](const dns::message_view& query, bool) {
        scripted_reply r;
        const dns::question q = (*query.questions().begin()).to_question();
        r.bytes = reply_to(query, dns::rcode::noerror, [&](dns::encoder& e) {
            for (unsigned i = 0; i < 130; ++i) {
                dns::a rec;
                rec.address = asio::ip::address_v4(0xC0000200u + i);
                e.answer(q.name, 60, rec);
            }
        });
        return r;
    });
    dns::resolver r(ioc, config_for({server.endpoint()}));
    bool called = false;
    r.async_query("huge.example.com", dns::rr_type::a, [&](boost::system::error_code ec, dns::response res) {
        called = true;
        BOOST_TEST(!ec);
        BOOST_TEST(res.tcp());
        BOOST_TEST_EQ(res.message().answers().size(), 130u);
        server.stop();
    });
    ioc.run();
    BOOST_TEST(called);
}

// A moved-from resolver stays usable, as an Asio I/O object does.
void test_move()
{
    asio::io_context ioc;
    fake_server server(ioc, standard_script);
    dns::resolver a(ioc, config_for({server.endpoint()}));
    dns::resolver b(std::move(a));
    int done = 0;
    b.async_lookup("www.example.com", [&](boost::system::error_code ec, dns::lookup_result) {
        BOOST_TEST(!ec);
        ++done;
    });
    a.async_lookup("www.example.com", [&](boost::system::error_code ec, dns::lookup_result) {
        BOOST_TEST(ec == dns::error::no_nameservers);
        ++done;
    });
    a.set_config(config_for({server.endpoint()}));
    a.async_lookup("192.0.2.1", [&](boost::system::error_code ec, dns::lookup_result) {
        BOOST_TEST(!ec);
        ++done;
    });
    asio::steady_timer t(ioc, 1s);
    t.async_wait([&](boost::system::error_code) { server.stop(); });
    ioc.run();
    BOOST_TEST_EQ(done, 3);
}

// A second lookup of the same host is answered from the cache.
void test_cache()
{
    asio::io_context ioc;
    fake_server server(ioc, standard_script);
    dns::resolver r(ioc, config_for({server.endpoint()}));
    r.set_cache(std::make_shared<dns::cache>());
    int done = 0;
    r.async_lookup("www.example.com", [&](boost::system::error_code ec, dns::lookup_result) {
        BOOST_TEST(!ec);
        const int asked = server.udp_queries;
        r.async_lookup("www.example.com", [&, asked](boost::system::error_code ec2,
                                                     dns::lookup_result res) {
            BOOST_TEST(!ec2);
            BOOST_TEST_EQ(res.addresses.size(), 2u);
            BOOST_TEST_EQ(server.udp_queries.load(), asked);
            ++done;
            server.stop();
        });
        r.async_query("www.example.com", dns::rr_type::a, [&](boost::system::error_code ec3,
                                                              dns::response res) {
            BOOST_TEST(!ec3);
            BOOST_TEST(res.from_cache());
            ++done;
        });
    });
    ioc.run();
    BOOST_TEST_EQ(done, 2);
}

} // namespace

int main()
{
    test_lookup();
    test_never_inline();
    test_failover_refused();
    test_failover_silent();
    test_truncation();
    test_query();
    test_cancellation();
    test_future();
    test_many_threads();
    test_cache();
    test_move();
    test_oversized_datagram();
    return boost::report_errors();
}
