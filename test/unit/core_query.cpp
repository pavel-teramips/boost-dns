//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// core::query against scripted event sequences: every row of SPEC section 4,
// rules 3 to 6, without a socket.

#include <boost/dns/core/query.hpp>
#include <boost/dns/error.hpp>

#include <boost/asio/error.hpp>

#include "core_harness.hpp"

#include <algorithm>

using namespace test;

namespace {

dns::question www_a()
{
    dns::question q;
    q.name = "www.example.com";
    q.type = dns::rr_type::a;
    return q;
}

auto one_address = [](dns::encoder& e) { e.answer("www.example.com", 300, v4("192.0.2.10")); };

// The query answers from the first server that has data.
void test_answer()
{
    dns::config c = servers(3);
    core::query q(c, www_a(), 0x1234);
    driver<core::query> d(q);
    q.start(t0);
    d.drain();

    auto s = d.take();
    BOOST_TEST_EQ(s.size(), 1u);
    BOOST_TEST(s[0].server == server(1));
    BOOST_TEST(!s[0].tcp);
    BOOST_TEST_EQ(s[0].id(), 0x1234);
    BOOST_TEST(s[0].has_opt());
    BOOST_TEST(q.deadline() == t0 + 5s);

    const auto r = reply(s[0], dns::rcode::noerror, one_address);
    q.on_datagram(t0 + 10ms, s[0].channel, bytes(r));
    d.drain();
    BOOST_TEST(q.done());
    BOOST_TEST(!q.result().error);
    BOOST_TEST_EQ(q.result().server, 0u);
    BOOST_TEST(!q.result().tcp);
    BOOST_TEST(q.result().message == r);
    BOOST_TEST_EQ(d.closed.size(), 1u);
}

// glibc's attempt times: 5 s, (5 << 1) / 3 = 3 s, (5 << 2) / 3 = 6 s, twice: 28 s.
void test_timeouts()
{
    dns::config c = servers(3);
    core::query q(c, www_a(), 1);
    driver<core::query> d(q);
    q.start(t0);
    d.drain();
    BOOST_TEST(q.deadline() == t0 + 5s);

    // An early or stale timer changes nothing.
    q.on_timeout(t0 + 4s);
    d.drain();
    BOOST_TEST(d.take().size() == 1u);
    BOOST_TEST(q.deadline() == t0 + 5s);

    const core::time_point expected[] = {t0 + 8s, t0 + 14s, t0 + 19s, t0 + 22s, t0 + 28s};
    const int expected_server[] = {2, 3, 1, 2, 3};
    core::time_point now = t0 + 5s;
    for (int i = 0; i < 5; ++i) {
        q.on_timeout(now);
        d.drain();
        auto s = d.take();
        BOOST_TEST_EQ(s.size(), 1u);
        BOOST_TEST(s[0].server == server(expected_server[i]));
        BOOST_TEST(q.deadline() == expected[i]);
        now = *q.deadline();
    }
    // The second pass reuses the sockets of the first.
    BOOST_TEST_EQ(d.opened.size(), 3u);

    q.on_timeout(t0 + 28s);
    d.drain();
    BOOST_TEST(q.done());
    BOOST_TEST(q.result().error == dns::error::timeout);
    BOOST_TEST(q.result().message.empty());
}

// A sub-second timeout keeps millisecond resolution; one server waits the
// same on every pass.
void test_timeout_resolution()
{
    dns::config c = servers(3);
    c.timeout = std::chrono::milliseconds(500);
    core::query q(c, www_a(), 1);
    driver<core::query> d(q);
    q.start(t0);
    d.drain();
    BOOST_TEST(q.deadline() == t0 + 500ms);
    q.on_timeout(t0 + 500ms);
    d.drain();
    BOOST_TEST(q.deadline() == t0 + 1000ms); // (500 << 1) / 3 = 333, at least 500
    q.on_timeout(t0 + 1000ms);
    d.drain();
    BOOST_TEST(q.deadline() == t0 + 1666ms); // (500 << 2) / 3

    dns::config one = servers(1);
    core::query q1(one, www_a(), 1);
    driver<core::query> d1(q1);
    q1.start(t0);
    d1.drain();
    q1.on_timeout(t0 + 5s);
    d1.drain();
    BOOST_TEST(q1.deadline() == t0 + 10s);
    q1.on_timeout(t0 + 10s);
    d1.drain();
    BOOST_TEST(q1.result().error == dns::error::timeout);
}

// SERVFAIL moves to the next server at once; a server that answers ends it.
void test_server_failure()
{
    dns::config c = servers(3);
    core::query q(c, www_a(), 7);
    driver<core::query> d(q);
    q.start(t0);
    d.drain();
    auto s = d.take();
    q.on_datagram(t0 + 1s, s[0].channel, bytes(reply(s[0], dns::rcode::servfail)));
    d.drain();
    s = d.take();
    BOOST_TEST_EQ(s.size(), 1u);
    BOOST_TEST(s[0].server == server(2));
    BOOST_TEST(q.deadline() == t0 + 1s + 3s);
    q.on_datagram(t0 + 2s, s[0].channel, bytes(reply(s[0], dns::rcode::noerror, one_address)));
    d.drain();
    BOOST_TEST(q.done());
    BOOST_TEST(!q.result().error);
    BOOST_TEST_EQ(q.result().server, 1u);
}

// Every server failing: the error is the most informative seen.
void test_exhausted_errors()
{
    struct row {
        dns::rcode code;
        dns::error expected;
    };
    const row rows[] = {
        {dns::rcode::servfail, dns::error::server_failure},
        {dns::rcode::refused, dns::error::refused},
        {dns::rcode::notimp, dns::error::not_implemented},
        {dns::rcode::yxdomain, dns::error::refused},
    };
    for (const row& r : rows) {
        dns::config c = servers(2);
        c.edns0 = false; // so that NOTIMP is not taken for a rejected OPT
        core::query q(c, www_a(), 7);
        driver<core::query> d(q);
        q.start(t0);
        d.drain();
        for (int i = 0; i < 4; ++i) {
            auto s = d.take();
            BOOST_TEST_EQ(s.size(), 1u);
            q.on_datagram(t0, s[0].channel, bytes(reply(s[0], r.code)));
            d.drain();
        }
        BOOST_TEST(q.done());
        BOOST_TEST(q.result().error == r.expected);
    }

    // SERVFAIL outranks a timeout seen on another server.
    dns::config c = servers(2);
    core::query q(c, www_a(), 7);
    driver<core::query> d(q);
    q.start(t0);
    d.drain();
    auto s = d.take();
    q.on_datagram(t0, s[0].channel, bytes(reply(s[0], dns::rcode::servfail)));
    d.drain();
    for (int i = 0; i < 3; ++i) {
        d.take();
        q.on_timeout(*q.deadline());
        d.drain();
    }
    BOOST_TEST(q.result().error == dns::error::server_failure);
}

// NXDOMAIN and NOERROR are final, with or without data: no other server is asked.
void test_final_answers()
{
    {
        dns::config c = servers(3);
        core::query q(c, www_a(), 9);
        driver<core::query> d(q);
        q.start(t0);
        d.drain();
        auto s = d.take();
        const auto r = reply(s[0], dns::rcode::nxdomain);
        q.on_datagram(t0, s[0].channel, bytes(r));
        d.drain();
        BOOST_TEST(q.result().error == dns::error::name_not_found);
        BOOST_TEST(q.result().message == r);
        BOOST_TEST(d.take().empty());
    }
    {
        dns::config c = servers(3);
        core::query q(c, www_a(), 9);
        driver<core::query> d(q);
        q.start(t0);
        d.drain();
        auto s = d.take();
        q.on_datagram(t0, s[0].channel, bytes(reply(s[0], dns::rcode::noerror)));
        d.drain();
        BOOST_TEST(q.result().error == dns::error::no_data);
        BOOST_TEST(!q.result().message.empty());
    }
    {
        // A CNAME chain ending in an A record is data; one ending nowhere is not.
        dns::config c = servers(1);
        core::query q(c, www_a(), 9);
        driver<core::query> d(q);
        q.start(t0);
        d.drain();
        auto s = d.take();
        q.on_datagram(t0, s[0].channel, bytes(reply(s[0], dns::rcode::noerror, [](dns::encoder& e) {
                          dns::cname alias;
                          alias.name = "web.example.net";
                          e.answer("WWW.example.com", 300, alias);
                          e.answer("web.example.net", 300, v4("192.0.2.11"));
                      })));
        d.drain();
        BOOST_TEST(!q.result().error);

        core::query q2(c, www_a(), 9);
        driver<core::query> d2(q2);
        q2.start(t0);
        d2.drain();
        s = d2.take();
        q2.on_datagram(t0, s[0].channel, bytes(reply(s[0], dns::rcode::noerror, [](dns::encoder& e) {
                           dns::cname alias;
                           alias.name = "web.example.net";
                           e.answer("www.example.com", 300, alias);
                           e.answer("other.example.net", 300, v4("192.0.2.11"));
                       })));
        d2.drain();
        BOOST_TEST(q2.result().error == dns::error::no_data);
    }
}

// A truncated reply is asked again over TCP, and the stream may arrive in pieces.
void test_truncation()
{
    dns::config c = servers(2);
    core::query q(c, www_a(), 0x0101);
    driver<core::query> d(q);
    q.start(t0);
    d.drain();
    auto udp = d.take();
    q.on_datagram(t0 + 1s, udp[0].channel, bytes(truncated_reply(udp[0])));
    d.drain();
    auto tcp = d.take();
    BOOST_TEST_EQ(tcp.size(), 1u);
    BOOST_TEST(tcp[0].tcp);
    BOOST_TEST(tcp[0].server == server(1));
    BOOST_TEST(tcp[0].message == udp[0].message);
    BOOST_TEST(q.deadline() == t0 + 6s);

    // A reply to something else first (another ID), then ours, split.
    sent_message other = tcp[0];
    other.message[0] ^= 0xFF;
    std::vector<unsigned char> stream = framed(reply(other, dns::rcode::noerror, one_address));
    const auto ours = framed(reply(tcp[0], dns::rcode::noerror, one_address));
    stream.insert(stream.end(), ours.begin(), ours.end());
    q.on_stream_data(t0 + 2s, tcp[0].channel, boost::span<const unsigned char>(stream.data(), 1));
    d.drain();
    BOOST_TEST(!q.done());
    q.on_stream_data(t0 + 2s, tcp[0].channel,
                     boost::span<const unsigned char>(stream.data() + 1, stream.size() - 1));
    d.drain();
    BOOST_TEST(q.done());
    BOOST_TEST(!q.result().error);
    BOOST_TEST(q.result().tcp);
    BOOST_TEST_EQ(q.result().server, 0u);
}

// A datagram the receiver cut short is truncated: the same server over TCP.
// One that is not this query's reply is still ignored.
void test_cut_datagram()
{
    dns::config c = servers(2);
    core::query q(c, www_a(), 0x0202);
    driver<core::query> d(q);
    q.start(t0);
    d.drain();
    auto udp = d.take();
    auto full = reply(udp[0], dns::rcode::noerror, one_address);
    sent_message other = udp[0];
    other.message[0] ^= 0xFF;
    q.on_datagram(t0, udp[0].channel, bytes(reply(other, dns::rcode::noerror, one_address)), true);
    d.drain();
    BOOST_TEST(d.take().empty());

    full.resize(full.size() - 3);
    q.on_datagram(t0, udp[0].channel, bytes(full), true);
    d.drain();
    auto tcp = d.take();
    BOOST_TEST_EQ(tcp.size(), 1u);
    BOOST_TEST(tcp[0].tcp);
    BOOST_TEST(tcp[0].server == server(1));
}

// A failed or silent TCP retry moves to the next server.
void test_truncation_failures()
{
    {
        dns::config c = servers(2);
        core::query q(c, www_a(), 3);
        driver<core::query> d(q);
        q.start(t0);
        d.drain();
        auto udp = d.take();
        q.on_datagram(t0, udp[0].channel, bytes(truncated_reply(udp[0])));
        d.drain();
        auto tcp = d.take();
        q.on_error(t0 + 1s, tcp[0].channel, boost::asio::error::connection_refused);
        d.drain();
        auto next = d.take();
        BOOST_TEST_EQ(next.size(), 1u);
        BOOST_TEST(next[0].server == server(2));
        BOOST_TEST(!next[0].tcp);
        BOOST_TEST(!d.channels[tcp[0].channel].open);
        // Everything else times out: the TCP failure is the more informative error.
        while (!q.done()) {
            d.take();
            q.on_timeout(*q.deadline());
            d.drain();
        }
        BOOST_TEST(q.result().error == dns::error::truncated_tcp_failed);
    }
    {
        dns::config c = servers(2);
        core::query q(c, www_a(), 3);
        driver<core::query> d(q);
        q.start(t0);
        d.drain();
        auto udp = d.take();
        q.on_datagram(t0, udp[0].channel, bytes(truncated_reply(udp[0])));
        d.drain();
        auto tcp = d.take();
        q.on_timeout(t0 + 5s);
        d.drain();
        auto next = d.take();
        BOOST_TEST_EQ(next.size(), 1u);
        BOOST_TEST(next[0].server == server(2));
        BOOST_TEST(!d.channels[tcp[0].channel].open);
    }
    {
        // A TCP reply that does not parse fails the server; over UDP it is dropped.
        dns::config c = servers(2);
        core::query q(c, www_a(), 3);
        driver<core::query> d(q);
        q.start(t0);
        d.drain();
        auto udp = d.take();
        auto broken = reply(udp[0], dns::rcode::noerror);
        broken[7] = 1; // one answer record that is not there
        q.on_datagram(t0, udp[0].channel, bytes(broken));
        d.drain();
        BOOST_TEST(d.take().empty());
        BOOST_TEST(!q.done());

        q.on_datagram(t0, udp[0].channel, bytes(truncated_reply(udp[0])));
        d.drain();
        auto tcp = d.take();
        q.on_stream_data(t0, tcp[0].channel, bytes(framed(broken)));
        d.drain();
        auto next = d.take();
        BOOST_TEST_EQ(next.size(), 1u);
        BOOST_TEST(next[0].server == server(2));
    }
}

// FORMERR to a query with OPT: the same server again without it, at once.
void test_edns_fallback()
{
    dns::config c = servers(2);
    core::query q(c, www_a(), 5);
    driver<core::query> d(q);
    q.start(t0);
    d.drain();
    auto s = d.take();
    BOOST_TEST(s[0].has_opt());
    q.on_datagram(t0 + 1s, s[0].channel, bytes(reply(s[0], dns::rcode::formerr)));
    d.drain();
    auto plain = d.take();
    BOOST_TEST_EQ(plain.size(), 1u);
    BOOST_TEST(plain[0].server == server(1));
    BOOST_TEST_EQ(plain[0].channel, s[0].channel);
    BOOST_TEST(!plain[0].has_opt());
    BOOST_TEST_EQ(plain[0].id(), s[0].id());
    BOOST_TEST(q.deadline() == t0 + 6s);

    // FORMERR to the plain query is the server's error.
    q.on_datagram(t0 + 2s, s[0].channel, bytes(reply(plain[0], dns::rcode::formerr)));
    d.drain();
    auto next = d.take();
    BOOST_TEST_EQ(next.size(), 1u);
    BOOST_TEST(next[0].server == server(2));
    BOOST_TEST(next[0].has_opt());

    // The server is remembered: the second pass asks it without OPT.
    q.on_timeout(*q.deadline());
    d.drain();
    auto second = d.take();
    BOOST_TEST(second[0].server == server(1));
    BOOST_TEST(!second[0].has_opt());

    // With edns0 off, no query carries OPT.
    dns::config off = servers(1);
    off.edns0 = false;
    core::query q2(off, www_a(), 5);
    driver<core::query> d2(q2);
    q2.start(t0);
    d2.drain();
    BOOST_TEST(!d2.take()[0].has_opt());
}

// Anything that is not this query's reply is ignored, and the wait goes on.
void test_ignored()
{
    dns::config c = servers(2);
    core::query q(c, www_a(), 0x4242);
    driver<core::query> d(q);
    q.start(t0);
    d.drain();
    auto s = d.take();

    sent_message wrong_id = s[0];
    wrong_id.message[1] ^= 1;
    q.on_datagram(t0, s[0].channel, bytes(reply(wrong_id, dns::rcode::noerror, one_address)));

    dns::header h;
    h.id = 0x4242;
    h.response = true;
    {
        dns::encoder e(h);
        e.question("other.example.com", dns::rr_type::a);
        q.on_datagram(t0, s[0].channel, bytes(*e.finish()));
    }
    {
        dns::encoder e(h);
        e.question("www.example.com", dns::rr_type::aaaa);
        q.on_datagram(t0, s[0].channel, bytes(*e.finish()));
    }
    {
        dns::header not_response = h;
        not_response.response = false;
        dns::encoder e(not_response);
        e.question("www.example.com", dns::rr_type::a);
        q.on_datagram(t0, s[0].channel, bytes(*e.finish()));
    }
    q.on_datagram(t0, 0xDEAD, bytes(reply(s[0], dns::rcode::noerror, one_address)));
    const std::vector<unsigned char> short_datagram(5, 0);
    q.on_datagram(t0, s[0].channel, bytes(short_datagram));
    d.drain();
    BOOST_TEST(!q.done());
    BOOST_TEST(d.take().empty());
    BOOST_TEST(q.deadline() == t0 + 5s);

    // The question matches whatever the case.
    dns::encoder e(h);
    e.question("WWW.Example.COM", dns::rr_type::a);
    e.answer("www.example.com", 60, v4("192.0.2.1"));
    q.on_datagram(t0, s[0].channel, bytes(*e.finish()));
    d.drain();
    BOOST_TEST(q.done());
    BOOST_TEST(!q.result().error);
}

// A reply from a server already passed still counts; a late error does not
// interrupt the server being waited on.
void test_late_replies()
{
    dns::config c = servers(3);
    core::query q(c, www_a(), 11);
    driver<core::query> d(q);
    q.start(t0);
    d.drain();
    auto first = d.take();
    q.on_timeout(t0 + 5s);
    d.drain();
    auto second = d.take();
    q.on_datagram(t0 + 6s, first[0].channel, bytes(reply(first[0], dns::rcode::servfail)));
    d.drain();
    BOOST_TEST(d.take().empty());
    BOOST_TEST(q.deadline() == t0 + 8s);

    q.on_timeout(t0 + 8s);
    d.drain();
    d.take();
    q.on_datagram(t0 + 9s, second[0].channel, bytes(reply(second[0], dns::rcode::noerror, one_address)));
    d.drain();
    BOOST_TEST(q.done());
    BOOST_TEST_EQ(q.result().server, 1u);
    BOOST_TEST_EQ(d.open_count(), 0u);
}

// glibc's exception to question matching: a bare 12-byte REFUSED.
void test_bare_error_reply()
{
    dns::config c = servers(2);
    core::query q(c, www_a(), 0x0A0B);
    driver<core::query> d(q);
    q.start(t0);
    d.drain();
    auto s = d.take();
    dns::header h;
    h.id = 0x0A0B;
    h.response = true;
    h.response_code = dns::rcode::refused;
    std::vector<unsigned char> bare;
    dns::encode_header(h, bare);
    q.on_datagram(t0, s[0].channel, bytes(bare));
    d.drain();
    auto next = d.take();
    BOOST_TEST_EQ(next.size(), 1u);
    BOOST_TEST(next[0].server == server(2));

    // A bare NOERROR is not an answer.
    h.response_code = dns::rcode::noerror;
    bare.clear();
    dns::encode_header(h, bare);
    q.on_datagram(t0, next[0].channel, bytes(bare));
    d.drain();
    BOOST_TEST(d.take().empty());
}

// A socket error fails the server at once; its channel is never used again.
void test_socket_errors()
{
    dns::config c = servers(2);
    core::query q(c, www_a(), 1);
    driver<core::query> d(q);
    q.start(t0);
    d.drain();
    auto s = d.take();
    q.on_error(t0 + 10ms, s[0].channel, boost::asio::error::connection_refused);
    d.drain();
    BOOST_TEST(!d.channels[s[0].channel].open);
    auto next = d.take();
    BOOST_TEST(next[0].server == server(2));
    BOOST_TEST(q.deadline() == t0 + 10ms + 5s); // (5 << 1) / 2

    // A late datagram on the closed channel is ignored.
    q.on_datagram(t0 + 20ms, s[0].channel, bytes(reply(s[0], dns::rcode::noerror, one_address)));
    d.drain();
    BOOST_TEST(!q.done());

    q.on_error(t0 + 30ms, next[0].channel, boost::asio::error::connection_refused);
    d.drain();
    // Second pass: fresh sockets, fresh channel IDs.
    auto again = d.take();
    BOOST_TEST(again[0].server == server(1));
    BOOST_TEST(again[0].channel != s[0].channel);
    q.on_error(t0 + 40ms, again[0].channel, boost::asio::error::connection_refused);
    d.drain();
    again = d.take();
    q.on_error(t0 + 50ms, again[0].channel, boost::asio::error::connection_refused);
    d.drain();
    BOOST_TEST(q.done());
    BOOST_TEST(q.result().error == boost::asio::error::connection_refused);
    BOOST_TEST_EQ(d.opened.size(), 4u);
}

// rotate: the first server is chosen by the caller; times follow the index.
void test_first_server()
{
    dns::config c = servers(3);
    core::query_settings settings;
    settings.first_server = 4; // modulo 3: server 2
    settings.channel_tag = 7;
    core::query q(c, www_a(), 1, settings);
    driver<core::query> d(q);
    q.start(t0);
    d.drain();
    auto s = d.take();
    BOOST_TEST(s[0].server == server(2));
    BOOST_TEST(q.deadline() == t0 + 3s);
    BOOST_TEST_EQ(s[0].channel >> 32, 7u);
    q.on_timeout(t0 + 3s);
    d.drain();
    BOOST_TEST(d.take()[0].server == server(3));
    q.on_timeout(*q.deadline());
    d.drain();
    BOOST_TEST(d.take()[0].server == server(1));
}

// Queries that cannot be sent, and cancellation.
void test_finish_without_network()
{
    {
        dns::config c;
        core::query q(c, www_a(), 1);
        driver<core::query> d(q);
        q.start(t0);
        d.drain();
        BOOST_TEST(q.result().error == dns::error::no_nameservers);
        BOOST_TEST(d.opened.empty());
    }
    {
        dns::config c = servers(1);
        dns::question bad = www_a();
        bad.name = "a..b";
        core::query q(c, bad, 1);
        driver<core::query> d(q);
        q.start(t0);
        d.drain();
        BOOST_TEST(q.result().error == dns::error::invalid_name);
    }
    {
        dns::config c = servers(2);
        core::query q(c, www_a(), 1);
        driver<core::query> d(q);
        q.start(t0);
        d.drain();
        q.cancel();
        d.drain();
        BOOST_TEST(q.done());
        BOOST_TEST(q.result().error == boost::asio::error::operation_aborted);
        q.cancel();
        q.on_timeout(t0 + 1h);
        d.drain();
    }
}

// A query object can be moved while a send is pending: its bytes move with it.
void test_move()
{
    dns::config c = servers(1);
    core::query q(c, www_a(), 0x5151);
    q.start(t0);
    core::query moved(std::move(q));
    driver<core::query> d(moved);
    d.drain();
    auto s = d.take();
    BOOST_TEST_EQ(s.size(), 1u);
    BOOST_TEST_EQ(s[0].id(), 0x5151);
}

} // namespace

int main()
{
    test_answer();
    test_timeouts();
    test_timeout_resolution();
    test_server_failure();
    test_exhausted_errors();
    test_final_answers();
    test_truncation();
    test_truncation_failures();
    test_cut_datagram();
    test_edns_fallback();
    test_ignored();
    test_late_replies();
    test_bare_error_reply();
    test_socket_errors();
    test_first_server();
    test_finish_without_network();
    test_move();
    return boost::report_errors();
}
