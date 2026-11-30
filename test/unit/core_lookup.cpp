//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// core::lookup against scripted event sequences: literals, the hosts file,
// A and AAAA together, and glibc's search-list rules (SPEC section 4).

#include <boost/dns/core/lookup.hpp>
#include <boost/dns/error.hpp>
#include <boost/dns/hosts.hpp>

#include <boost/asio/error.hpp>

#include "core_harness.hpp"

#include <algorithm>
#include <set>
#include <system_error>

using namespace test;

namespace {

struct counter {
    std::uint16_t next = 100;
    std::uint16_t operator()() { return next++; }
};

std::vector<std::string> strings(const std::vector<ip::address>& addresses)
{
    std::vector<std::string> out;
    for (const ip::address& a : addresses) {
        out.push_back(a.to_string());
    }
    return out;
}

using lookup_driver = driver<core::lookup>;

// Answers every pending question with what `answer` returns for it.
template <class F>
void answer_all(core::lookup& l, lookup_driver& d, core::time_point now, F answer)
{
    for (const sent_message& s : d.take()) {
        l.on_datagram(now, s.channel, bytes(answer(s)));
    }
    d.drain();
}

std::vector<unsigned char> nxdomain(const sent_message& s)
{
    return reply(s, dns::rcode::nxdomain);
}

std::vector<unsigned char> addresses_for(const sent_message& s)
{
    return reply(s, dns::rcode::noerror, [&](dns::encoder& e) {
        const dns::question q = s.question();
        if (q.type == dns::rr_type::a) {
            e.answer(q.name, 60, v4("192.0.2.80"));
            e.answer(q.name, 60, v4("192.0.2.81"));
        } else {
            e.answer(q.name, 60, v6("2001:db8::80"));
        }
    });
}

void test_literals()
{
    dns::config c = servers(1);
    {
        core::lookup l(c, "192.0.2.7", {}, counter());
        lookup_driver d(l);
        l.start(t0);
        d.drain();
        BOOST_TEST(!l.error());
        BOOST_TEST(strings(l.result().addresses) == std::vector<std::string>({"192.0.2.7"}));
        BOOST_TEST(l.result().source == dns::answer_source::literal);
        BOOST_TEST(d.opened.empty());
    }
    {
        core::lookup l(c, "2001:db8::1", {}, counter());
        lookup_driver d(l);
        l.start(t0);
        d.drain();
        BOOST_TEST(strings(l.result().addresses) == std::vector<std::string>({"2001:db8::1"}));
    }
    {
        dns::lookup_options v4only;
        v4only.family = dns::address_family::ipv4;
        core::lookup l(c, "2001:db8::1", v4only, counter());
        lookup_driver d(l);
        l.start(t0);
        d.drain();
        BOOST_TEST(l.error() == dns::error::no_data);
    }
    for (const char* bad : {"", "a..b", "-.example..com"}) {
        core::lookup l(c, bad, {}, counter());
        lookup_driver d(l);
        l.start(t0);
        d.drain();
        BOOST_TEST(l.error() == dns::error::invalid_name);
    }
}

void test_hosts()
{
    dns::config c = servers(1);
    c.hosts = dns::parse_hosts("192.0.2.50 printer.example printer\n"
                               "2001:db8::50 printer\n"
                               "192.0.2.51 v4only\n");
    {
        core::lookup l(c, "PRINTER", {}, counter());
        lookup_driver d(l);
        l.start(t0);
        d.drain();
        BOOST_TEST(!l.error());
        BOOST_TEST(strings(l.result().addresses) ==
                   std::vector<std::string>({"2001:db8::50", "192.0.2.50"}));
        BOOST_TEST_EQ(l.result().canonical_name, "printer.example");
        BOOST_TEST(l.result().source == dns::answer_source::hosts);
        BOOST_TEST(d.opened.empty());
    }
    {
        dns::lookup_options v6;
        v6.family = dns::address_family::ipv6;
        core::lookup l(c, "printer", v6, counter());
        lookup_driver d(l);
        l.start(t0);
        d.drain();
        BOOST_TEST(strings(l.result().addresses) == std::vector<std::string>({"2001:db8::50"}));
    }
    {
        // The file has no IPv6 address for the name: the nameservers are asked.
        dns::lookup_options v6;
        v6.family = dns::address_family::ipv6;
        core::lookup l(c, "v4only", v6, counter());
        lookup_driver d(l);
        l.start(t0);
        d.drain();
        BOOST_TEST_EQ(d.opened.size(), 1u);
    }
    {
        dns::lookup_options no_hosts;
        no_hosts.use_hosts = false;
        core::lookup l(c, "printer", no_hosts, counter());
        lookup_driver d(l);
        l.start(t0);
        d.drain();
        BOOST_TEST_EQ(d.opened.size(), 2u);
    }
}

// A and AAAA go out together, on channels of different queries; the result
// lists IPv6 first.
void test_both_families()
{
    dns::config c = servers(2);
    core::lookup l(c, "www.example.com", {}, counter());
    lookup_driver d(l);
    l.start(t0);
    d.drain();
    auto s = d.take();
    BOOST_TEST_EQ(s.size(), 2u);
    BOOST_TEST((s[0].channel >> 32) != (s[1].channel >> 32));
    BOOST_TEST(s[0].id() != s[1].id());
    std::set<dns::rr_type> types{s[0].question().type, s[1].question().type};
    BOOST_TEST(types == std::set<dns::rr_type>({dns::rr_type::a, dns::rr_type::aaaa}));
    BOOST_TEST(l.deadline() == t0 + 5s);

    const sent_message& a = s[0].question().type == dns::rr_type::a ? s[0] : s[1];
    const sent_message& aaaa = s[0].question().type == dns::rr_type::a ? s[1] : s[0];
    l.on_datagram(t0 + 1s, a.channel, bytes(addresses_for(a)));
    d.drain();
    BOOST_TEST(!l.done());
    BOOST_TEST(l.deadline() == t0 + 5s);

    l.on_datagram(t0 + 2s, aaaa.channel, bytes(addresses_for(aaaa)));
    d.drain();
    BOOST_TEST(l.done());
    BOOST_TEST(!l.error());
    BOOST_TEST(strings(l.result().addresses) ==
               std::vector<std::string>({"2001:db8::80", "192.0.2.80", "192.0.2.81"}));
    BOOST_TEST_EQ(l.result().canonical_name, "www.example.com");
    BOOST_TEST(l.result().source == dns::answer_source::dns);
}

// One family answering is enough; the other family's failure is ignored.
void test_one_family_answers()
{
    dns::config c = servers(1);
    c.attempts = 1;
    core::lookup l(c, "www.example.com", {}, counter());
    lookup_driver d(l);
    l.start(t0);
    d.drain();
    answer_all(l, d, t0, [](const sent_message& s) {
        return s.question().type == dns::rr_type::a ? addresses_for(s)
                                                    : reply(s, dns::rcode::servfail);
    });
    BOOST_TEST(l.done());
    BOOST_TEST(strings(l.result().addresses) ==
               std::vector<std::string>({"192.0.2.80", "192.0.2.81"}));
}

// Search list: no data for a candidate moves on, and wins as the final error.
void test_search_no_data()
{
    dns::config c = servers(1);
    c.search = {"corp.example", "example.net"};
    core::lookup l(c, "printer", {}, counter());
    lookup_driver d(l);
    l.start(t0);
    d.drain();

    std::vector<std::string> asked;
    auto record = [&](const sent_message& s) { asked.push_back(s.question().name); };
    for (const sent_message& s : d.take()) {
        record(s);
        l.on_datagram(t0, s.channel, bytes(nxdomain(s)));
    }
    d.drain();
    for (const sent_message& s : d.take()) {
        record(s);
        const bool aaaa = s.question().type == dns::rr_type::aaaa;
        l.on_datagram(t0, s.channel, bytes(reply(s, aaaa ? dns::rcode::noerror : dns::rcode::nxdomain)));
    }
    d.drain();
    for (const sent_message& s : d.take()) {
        record(s);
        l.on_datagram(t0, s.channel, bytes(nxdomain(s)));
    }
    d.drain();
    BOOST_TEST(l.done());
    BOOST_TEST(l.error() == dns::error::no_data);
    BOOST_TEST(asked == std::vector<std::string>({"printer.corp.example", "printer.corp.example",
                                                  "printer.example.net", "printer.example.net",
                                                  "printer", "printer"}));
}

// A timeout ends the search list, but the name itself is still asked last.
void test_search_timeout_then_as_is()
{
    dns::config c = servers(1);
    c.attempts = 1;
    c.search = {"corp.example", "example.net"};
    core::lookup l(c, "printer", {}, counter());
    lookup_driver d(l);
    l.start(t0);
    d.drain();
    BOOST_TEST_EQ(d.take().size(), 2u);
    l.on_timeout(t0 + 5s);
    d.drain();
    auto s = d.take();
    BOOST_TEST_EQ(s.size(), 2u);
    BOOST_TEST_EQ(s[0].question().name, "printer");
    for (const sent_message& m : s) {
        l.on_datagram(t0 + 6s, m.channel, bytes(addresses_for(m)));
    }
    d.drain();
    BOOST_TEST(l.done());
    BOOST_TEST(!l.error());
    BOOST_TEST_EQ(l.result().canonical_name, "printer");
}

// The name tried first failing in any way moves on to the search list, and
// its error is the lookup's error.
void test_as_is_first_failure()
{
    dns::config c = servers(1);
    c.attempts = 1;
    c.search = {"corp.example"};
    core::lookup l(c, "api.internal", {}, counter());
    lookup_driver d(l);
    l.start(t0);
    d.drain();
    auto s = d.take();
    BOOST_TEST_EQ(s[0].question().name, "api.internal");
    l.on_timeout(t0 + 5s);
    d.drain();
    s = d.take();
    BOOST_TEST_EQ(s.size(), 2u);
    BOOST_TEST_EQ(s[0].question().name, "api.internal.corp.example");
    for (const sent_message& m : s) {
        l.on_datagram(t0 + 6s, m.channel, bytes(nxdomain(m)));
    }
    d.drain();
    BOOST_TEST(l.done());
    BOOST_TEST(l.error() == dns::error::timeout);
}

// SERVFAIL moves on to the next suffix and is the error when nothing better came.
void test_search_server_failure()
{
    dns::config c = servers(1);
    c.attempts = 1;
    c.search = {"corp.example"};
    core::lookup l(c, "printer", {}, counter());
    lookup_driver d(l);
    l.start(t0);
    d.drain();
    answer_all(l, d, t0, [](const sent_message& s) { return reply(s, dns::rcode::servfail); });
    BOOST_TEST(!l.done());
    answer_all(l, d, t0, nxdomain);
    BOOST_TEST(l.done());
    BOOST_TEST(l.error() == dns::error::server_failure);
}

// Between the families of one candidate, the more informative error wins.
void test_family_error_rank()
{
    dns::config c = servers(1);
    c.attempts = 1;
    core::lookup l(c, "www.example.com", {}, counter());
    lookup_driver d(l);
    l.start(t0);
    d.drain();
    answer_all(l, d, t0, [](const sent_message& s) {
        return reply(s, s.question().type == dns::rr_type::a ? dns::rcode::refused
                                                              : dns::rcode::nxdomain);
    });
    BOOST_TEST(l.done());
    BOOST_TEST(l.error() == dns::error::name_not_found);
}

// single-request: A first, AAAA once A is answered.
void test_single_request()
{
    dns::config c = servers(1);
    c.single_request = true;
    core::lookup l(c, "www.example.com", {}, counter());
    lookup_driver d(l);
    l.start(t0);
    d.drain();
    auto s = d.take();
    BOOST_TEST_EQ(s.size(), 1u);
    BOOST_TEST(s[0].question().type == dns::rr_type::a);
    l.on_datagram(t0, s[0].channel, bytes(addresses_for(s[0])));
    d.drain();
    s = d.take();
    BOOST_TEST_EQ(s.size(), 1u);
    BOOST_TEST(s[0].question().type == dns::rr_type::aaaa);
    l.on_datagram(t0, s[0].channel, bytes(addresses_for(s[0])));
    d.drain();
    BOOST_TEST_EQ(l.result().addresses.size(), 3u);
}

// An address record that does not decode is an error, never an address.
void test_malformed_address()
{
    dns::config c = servers(1);
    dns::lookup_options ipv4_only;
    ipv4_only.family = dns::address_family::ipv4;
    core::lookup l(c, "www.example.com", ipv4_only, counter());
    lookup_driver d(l);
    l.start(t0);
    d.drain();
    answer_all(l, d, t0, [](const sent_message& s) {
        return reply(s, dns::rcode::noerror, [](dns::encoder& e) {
            const unsigned char three[] = {192, 0, 2};
            e.answer("www.example.com", dns::rr_type::a, dns::rr_class::in, 60,
                     boost::span<const unsigned char>(three, 3));
        });
    });
    BOOST_TEST(l.done());
    BOOST_TEST(l.error() == dns::error::malformed_reply);
    BOOST_TEST(l.result().addresses.empty());
}

// The canonical name is where the CNAME chain ends.
void test_canonical_name()
{
    dns::config c = servers(1);
    dns::lookup_options ipv4_only;
    ipv4_only.family = dns::address_family::ipv4;
    core::lookup l(c, "www.example.com.", ipv4_only, counter());
    lookup_driver d(l);
    l.start(t0);
    d.drain();
    answer_all(l, d, t0, [](const sent_message& s) {
        return reply(s, dns::rcode::noerror, [](dns::encoder& e) {
            dns::cname alias;
            alias.name = "edge.cdn.example.net";
            e.answer("www.example.com", 60, alias);
            e.answer("edge.cdn.example.net", 60, v4("192.0.2.99"));
            e.answer("unrelated.example.net", 60, v4("192.0.2.98"));
        });
    });
    BOOST_TEST(!l.error());
    BOOST_TEST(strings(l.result().addresses) == std::vector<std::string>({"192.0.2.99"}));
    BOOST_TEST_EQ(l.result().canonical_name, "edge.cdn.example.net");
}

// Events for the channels of a finished candidate are ignored.
void test_stale_channels()
{
    dns::config c = servers(1);
    c.search = {"corp.example"};
    core::lookup l(c, "printer", {}, counter());
    lookup_driver d(l);
    l.start(t0);
    d.drain();
    auto first = d.take();
    for (const sent_message& m : first) {
        l.on_datagram(t0, m.channel, bytes(nxdomain(m)));
    }
    d.drain();
    auto second = d.take();
    BOOST_TEST_EQ(second.size(), 2u);
    l.on_datagram(t0, first[0].channel, bytes(addresses_for(first[0])));
    l.on_error(t0, first[1].channel, boost::asio::error::connection_refused);
    d.drain();
    BOOST_TEST(!l.done());
    BOOST_TEST(d.take().empty());
}

void test_cancel_and_no_servers()
{
    {
        dns::config c = servers(2);
        core::lookup l(c, "www.example.com", {}, counter());
        lookup_driver d(l);
        l.start(t0);
        d.drain();
        l.cancel();
        d.drain();
        BOOST_TEST(l.error() == boost::asio::error::operation_aborted);
        BOOST_TEST_EQ(d.open_count(), 0u);
    }
    {
        dns::config c;
        core::lookup l(c, "www.example.com", {}, counter());
        lookup_driver d(l);
        l.start(t0);
        d.drain();
        BOOST_TEST(l.error() == dns::error::no_nameservers);
    }
}

// An ID source that throws ends the lookup with its error, never leaves it
// unfinished without a deadline.
void test_failing_ids()
{
    dns::config c = servers(1);
    c.search = {"corp.example"};
    int calls = 0;
    core::lookup l(c, "printer", {}, [&calls]() -> std::uint16_t {
        if (++calls > 2) {
            throw std::system_error(std::make_error_code(std::errc::io_error));
        }
        return 1;
    });
    lookup_driver d(l);
    l.start(t0);
    d.drain();
    for (const sent_message& m : d.take()) {
        l.on_datagram(t0, m.channel, bytes(nxdomain(m)));
    }
    d.drain(); // the next candidate cannot draw an ID
    BOOST_TEST(l.done());
    BOOST_TEST(l.error() == std::errc::io_error);
    BOOST_TEST_EQ(d.open_count(), 0u);
}

// The bytes of an earlier candidate's sends stay valid while the lookup lives.
void test_send_bytes_outlive_candidate()
{
    dns::config c = servers(1);
    c.search = {"corp.example"};
    core::lookup l(c, "printer", {}, counter());
    l.start(t0);
    std::vector<core::action> sends;
    std::vector<std::vector<unsigned char>> copies;
    while (auto a = l.next_action()) {
        if (a->type == core::action_type::send) {
            sends.push_back(*a);
            copies.emplace_back(a->data.begin(), a->data.end());
        }
    }
    for (std::size_t i = 0; i < sends.size(); ++i) {
        sent_message m;
        m.message = copies[i];
        l.on_datagram(t0, sends[i].channel, bytes(nxdomain(m)));
    }
    // The first candidate's queries are finished; their bytes are still intact.
    for (std::size_t i = 0; i < sends.size(); ++i) {
        BOOST_TEST(std::equal(sends[i].data.begin(), sends[i].data.end(), copies[i].begin()));
    }
}

} // namespace

int main()
{
    test_literals();
    test_hosts();
    test_both_families();
    test_one_family_answers();
    test_search_no_data();
    test_search_timeout_then_as_is();
    test_as_is_first_failure();
    test_search_server_failure();
    test_family_error_rank();
    test_single_request();
    test_malformed_address();
    test_canonical_name();
    test_stale_channels();
    test_cancel_and_no_servers();
    test_failing_ids();
    test_send_bytes_outlive_candidate();
    return boost::report_errors();
}
