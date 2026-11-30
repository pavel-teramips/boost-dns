//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// The TTL cache: positive and negative (RFC 2308) lifetimes, aging, caps,
// LRU eviction, and its use by core::query and core::lookup.

#include <boost/dns/cache.hpp>
#include <boost/dns/core/lookup.hpp>
#include <boost/dns/core/query.hpp>
#include <boost/dns/error.hpp>

#include "core_harness.hpp"

using namespace test;

namespace {

dns::question www()
{
    dns::question q;
    q.name = "www.example.com";
    q.type = dns::rr_type::a;
    return q;
}

// A reply to `q` as a server would send it, built without a sent query.
template <class F>
std::vector<unsigned char> reply_for(const dns::question& q, dns::rcode rc, F fill)
{
    dns::header h;
    h.id = 7;
    h.response = true;
    h.response_code = rc;
    dns::encoder e(h);
    e.question(q);
    fill(e);
    return *e.finish();
}

std::vector<std::uint32_t> ttls(const std::vector<unsigned char>& m)
{
    std::vector<std::uint32_t> out;
    auto view = dns::message_view::parse(bytes(m));
    for (const dns::record r : view->answers()) {
        out.push_back(r.ttl());
    }
    for (const dns::record r : view->authority()) {
        out.push_back(r.ttl());
    }
    return out;
}

dns::soa zone_soa(std::uint32_t minimum)
{
    dns::soa s;
    s.mname = "ns.example.com";
    s.rname = "hostmaster.example.com";
    s.minimum = minimum;
    return s;
}

void test_positive()
{
    dns::cache c;
    const auto r = reply_for(www(), dns::rcode::noerror, [](dns::encoder& e) {
        e.answer("www.example.com", 300, v4("192.0.2.1"));
        e.answer("www.example.com", 60, v4("192.0.2.2"));
        e.opt(1232);
    });
    c.store(www(), bytes(r), t0);
    BOOST_TEST_EQ(c.size(), 1u);

    // Served with every TTL lowered by its age; the OPT record's flags untouched.
    auto hit = c.find(www(), t0 + 10s);
    BOOST_TEST(hit.has_value());
    if (hit) {
        BOOST_TEST(ttls(*hit) == std::vector<std::uint32_t>({290, 50}));
        auto view = dns::message_view::parse(bytes(*hit));
        BOOST_TEST_EQ(view->opt()->ttl(), 0u);
    }

    // The name matches in any case, with or without the trailing dot.
    dns::question other_case = www();
    other_case.name = "WWW.Example.COM.";
    BOOST_TEST(c.find(other_case, t0 + 1s).has_value());

    // Kept for the smallest TTL: gone after 60 s.
    BOOST_TEST(!c.find(www(), t0 + 60s).has_value());
    BOOST_TEST_EQ(c.size(), 0u);

    // Another type is another entry.
    c.store(www(), bytes(r), t0);
    dns::question aaaa = www();
    aaaa.type = dns::rr_type::aaaa;
    BOOST_TEST(!c.find(aaaa, t0).has_value());
}

void test_negative()
{
    dns::cache c;
    // NXDOMAIN with an SOA: the smaller of its TTL and its minimum.
    const auto nx = reply_for(www(), dns::rcode::nxdomain, [](dns::encoder& e) {
        e.authority("example.com", 3600, zone_soa(300));
    });
    c.store(www(), bytes(nx), t0);
    BOOST_TEST(c.find(www(), t0 + 299s).has_value());
    BOOST_TEST(!c.find(www(), t0 + 300s).has_value());

    // No data, with an SOA: the same.
    const auto nodata = reply_for(www(), dns::rcode::noerror, [](dns::encoder& e) {
        e.authority("example.com", 120, zone_soa(900));
    });
    c.store(www(), bytes(nodata), t0);
    BOOST_TEST(c.find(www(), t0 + 119s).has_value());
    BOOST_TEST(!c.find(www(), t0 + 120s).has_value());

    // Without an SOA there is no negative TTL: not kept.
    c.store(www(), bytes(reply_for(www(), dns::rcode::nxdomain, [](dns::encoder&) {})), t0);
    BOOST_TEST_EQ(c.size(), 0u);

    // Failures are never kept; nor is a zero TTL.
    c.store(www(), bytes(reply_for(www(), dns::rcode::servfail, [](dns::encoder&) {})), t0);
    c.store(www(), bytes(reply_for(www(), dns::rcode::noerror, [](dns::encoder& e) {
                e.answer("www.example.com", 0, v4("192.0.2.1"));
            })),
            t0);
    BOOST_TEST_EQ(c.size(), 0u);
}

// The query flags are part of the key: a reply fetched with checking
// disabled does not answer a query that wants checking.
void test_flags()
{
    dns::cache c;
    const auto r = reply_for(www(), dns::rcode::noerror, [](dns::encoder& e) {
        e.answer("www.example.com", 300, v4("192.0.2.1"));
    });
    dns::query_flags unchecked;
    unchecked.checking_disabled = true;
    c.store(www(), bytes(r), t0, unchecked);
    BOOST_TEST(!c.find(www(), t0).has_value());
    BOOST_TEST(c.find(www(), t0, unchecked).has_value());
    dns::query_flags dnssec;
    dnssec.dnssec_ok = true;
    BOOST_TEST(!c.find(www(), t0, dnssec).has_value());

    // Through core::query: a CD query's answer is not reused by a plain one.
    dns::cache shared;
    dns::config cfg = servers(1);
    core::query_settings cd;
    cd.cache = &shared;
    cd.checking_disabled = true;
    core::query first(cfg, www(), 1, cd);
    driver<core::query> d1(first);
    first.start(t0);
    d1.drain();
    auto s = d1.take();
    first.on_datagram(t0, s[0].channel, bytes(reply(s[0], dns::rcode::noerror, [](dns::encoder& e) {
                          e.answer("www.example.com", 60, v4("192.0.2.1"));
                      })));
    d1.drain();
    core::query_settings plain;
    plain.cache = &shared;
    core::query second(cfg, www(), 2, plain);
    driver<core::query> d2(second);
    second.start(t0);
    d2.drain();
    BOOST_TEST(!second.done());
    BOOST_TEST_EQ(d2.opened.size(), 1u);
}

// RFC 2181 section 8: a TTL of 2^31 or more counts as zero.
void test_huge_ttl()
{
    dns::cache c;
    c.store(www(), bytes(reply_for(www(), dns::rcode::noerror, [](dns::encoder& e) {
                e.answer("www.example.com", 0x80000000u, v4("192.0.2.1"));
            })),
            t0);
    BOOST_TEST_EQ(c.size(), 0u);
}

void test_limits()
{
    dns::cache_options o;
    o.max_entries = 2;
    o.max_ttl = std::chrono::seconds(100);
    dns::cache c(o);
    auto question_for = [](const char* name) {
        dns::question q = www();
        q.name = name;
        return q;
    };
    auto answer = [&](const char* name) {
        return reply_for(question_for(name), dns::rcode::noerror, [&](dns::encoder& e) {
            e.answer(name, 1000000, v4("192.0.2.1"));
        });
    };
    c.store(question_for("a.example"), bytes(answer("a.example")), t0);
    c.store(question_for("b.example"), bytes(answer("b.example")), t0);
    BOOST_TEST(c.find(question_for("a.example"), t0).has_value()); // a is now the most recent
    c.store(question_for("c.example"), bytes(answer("c.example")), t0);
    BOOST_TEST_EQ(c.size(), 2u);
    BOOST_TEST(c.find(question_for("a.example"), t0).has_value());
    BOOST_TEST(!c.find(question_for("b.example"), t0).has_value());

    // The TTL is capped.
    BOOST_TEST(!c.find(question_for("a.example"), t0 + 100s).has_value());

    c.clear();
    BOOST_TEST_EQ(c.size(), 0u);
}

// A query answered once is answered from the cache the next time, without a socket.
void test_query_uses_cache()
{
    dns::cache c;
    dns::config cfg = servers(1);
    core::query_settings settings;
    settings.cache = &c;

    core::query first(cfg, www(), 1, settings);
    driver<core::query> d1(first);
    first.start(t0);
    d1.drain();
    auto s = d1.take();
    first.on_datagram(t0, s[0].channel, bytes(reply(s[0], dns::rcode::noerror, [](dns::encoder& e) {
                          e.answer("www.example.com", 60, v4("192.0.2.1"));
                      })));
    d1.drain();
    BOOST_TEST(!first.result().from_cache);

    core::query second(cfg, www(), 2, settings);
    driver<core::query> d2(second);
    second.start(t0 + 5s);
    d2.drain();
    BOOST_TEST(second.done());
    BOOST_TEST(!second.result().error);
    BOOST_TEST(second.result().from_cache);
    BOOST_TEST(d2.opened.empty());

    // A lookup's questions use it too.
    core::lookup l(cfg, "www.example.com", {}, [] { return std::uint16_t(3); }, 0, &c);
    driver<core::lookup> d3(l);
    l.start(t0 + 6s);
    d3.drain();
    // The A question was answered from the cache; only AAAA goes out.
    auto sent = d3.take();
    BOOST_TEST_EQ(sent.size(), 1u);
    BOOST_TEST(sent[0].question().type == dns::rr_type::aaaa);
    l.on_datagram(t0 + 6s, sent[0].channel, bytes(reply(sent[0], dns::rcode::noerror)));
    d3.drain();
    BOOST_TEST(!l.error());
    BOOST_TEST_EQ(l.result().addresses.size(), 1u);
}

} // namespace

int main()
{
    test_positive();
    test_negative();
    test_flags();
    test_huge_ttl();
    test_limits();
    test_query_uses_cache();
    return boost::report_errors();
}
