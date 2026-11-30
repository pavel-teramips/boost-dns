//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// The Corosio resolver against in-process nameservers. The nameservers run
// on Asio, on a thread of their own; the resolver runs on Corosio.

#include <boost/dns/corosio_resolver.hpp>
#include <boost/dns/error.hpp>
#include <boost/dns/rdata.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/capy/cond.hpp>
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/core/lightweight_test.hpp>
#include <boost/corosio/io_context.hpp>
#include <boost/corosio/timeout.hpp>

#include "../unit/fake_server.hpp"

#include <atomic>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

namespace dns = boost::dns;
namespace asio = boost::asio;
namespace capy = boost::capy;
namespace corosio = boost::corosio;
using namespace std::chrono_literals;
using test::fake_server;
using test::reply_to;
using test::scripted_reply;

namespace {

scripted_reply answer(const dns::message_view& query, bool tcp)
{
    scripted_reply r;
    const dns::question q = (*query.questions().begin()).to_question();
    if (q.name.rfind("big.", 0) == 0 && !tcp) {
        r.bytes = reply_to(query, dns::rcode::noerror, [](dns::encoder&) {}, true);
        return r;
    }
    if (q.name.rfind("nx.", 0) == 0) {
        r.bytes = reply_to(query, dns::rcode::nxdomain);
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

scripted_reply silence(const dns::message_view&, bool)
{
    scripted_reply r;
    r.silent = true;
    return r;
}

// Nameservers on their own thread for the duration of a test.
struct servers {
    asio::io_context ioc;
    fake_server good{ioc, answer};
    fake_server mute{ioc, silence};
    std::thread runner;

    servers()
        : runner([this] { ioc.run(); })
    {}

    ~servers()
    {
        good.stop();
        mute.stop();
        runner.join();
    }
};

dns::config config_for(std::initializer_list<dns::endpoint> list)
{
    dns::config c;
    c.nameservers = list;
    c.timeout = std::chrono::milliseconds(300);
    return c;
}

template <class Task>
void run(corosio::io_context& ioc, Task t)
{
    capy::run_async(ioc.get_executor())(std::move(t));
    ioc.run();
}

capy::task<> lookups(dns::corosio_resolver& r, int& done)
{
    {
        auto [ec, result] = co_await r.lookup("www.example.com");
        BOOST_TEST(!ec);
        BOOST_TEST_EQ(result.addresses.size(), 2u);
        if (result.addresses.size() == 2) {
            BOOST_TEST(result.addresses[0].is_v6());
            BOOST_TEST(result.addresses[1].is_v4());
        }
        ++done;
    }
    {
        auto [ec, result] = co_await r.lookup("192.0.2.9");
        BOOST_TEST(!ec);
        BOOST_TEST(result.source == dns::answer_source::literal);
        ++done;
    }
    {
        auto [ec, result] = co_await r.lookup("nx.example.com");
        BOOST_TEST(ec == std::error_code(boost::system::error_code(dns::error::name_not_found)));
        ++done;
    }
    {
        auto [ec, res] = co_await r.query("big.example.com", dns::rr_type::a);
        BOOST_TEST(!ec);
        BOOST_TEST(res.tcp());
        BOOST_TEST_EQ(res.message().answers().size(), 1u);
        ++done;
    }
}

void test_lookups()
{
    servers s;
    corosio::io_context ioc;
    // The silent server comes first: every question waits it out, then fails over.
    dns::corosio_resolver r(ioc, config_for({s.mute.endpoint(), s.good.endpoint()}));
    int done = 0;
    run(ioc, lookups(r, done));
    BOOST_TEST_EQ(done, 4);
}

// The awaiting coroutine's stop token ends a lookup at once; here through
// Corosio's timeout, 50 ms into a lookup that would take a minute.
capy::task<> cancelled(dns::corosio_resolver& r, bool& done)
{
    const auto start = std::chrono::steady_clock::now();
    auto [ec, result] = co_await corosio::timeout(r.lookup("www.example.com"), 50ms);
    BOOST_TEST(ec == capy::cond::timeout);
    BOOST_TEST(std::chrono::steady_clock::now() - start < 2s);
    done = true;
}

void test_cancellation()
{
    servers s;
    corosio::io_context ioc;
    dns::config c = config_for({s.mute.endpoint()});
    c.timeout = std::chrono::seconds(30);
    dns::corosio_resolver r(ioc, c);
    bool done = false;
    run(ioc, cancelled(r, done));
    BOOST_TEST(done);
}

capy::task<> one_lookup(dns::corosio_resolver& r, int i, std::atomic<int>& ok)
{
    auto [ec, result] = co_await r.lookup("host" + std::to_string(i) + ".example.com");
    if (!ec && result.addresses.size() == 2) {
        ++ok;
    }
}

// Many lookups at once on a four-thread io_context: each runs on a strand.
void test_many_threads()
{
    servers s;
    corosio::io_context ioc(4);
    dns::corosio_resolver r(ioc, config_for({s.good.endpoint()}));
    std::atomic<int> ok{0};
    const int count = 100;
    for (int i = 0; i < count; ++i) {
        capy::run_async(ioc.get_executor())(one_lookup(r, i, ok));
    }
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i) {
        threads.emplace_back([&] { ioc.run(); });
    }
    for (auto& t : threads) {
        t.join();
    }
    BOOST_TEST_EQ(ok.load(), count);
}

} // namespace

int main()
{
    test_lookups();
    test_cancellation();
    test_many_threads();
    return boost::report_errors();
}
