//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// Compiled with BOOST_DNS_SEPARATE_COMPILATION and linked against src/src.cpp.
// It touches every out-of-line entry point so that a function left out of
// src.hpp, or declared without BOOST_DNS_DECL, fails to link here.

#include <boost/dns.hpp>

#include <boost/asio/ip/address.hpp>
#include <boost/core/lightweight_test.hpp>

#include <string>
#include <vector>

#if !defined(BOOST_DNS_SEPARATE_COMPILATION) || defined(BOOST_DNS_HEADER_ONLY)
#error "this test must be built in separate compilation mode"
#endif

namespace dns = boost::dns;

int main()
{
    boost::system::error_code ec = dns::error::malformed_reply;
    BOOST_TEST(ec == dns::error::malformed_reply);
    BOOST_TEST(!ec.message().empty());

    BOOST_TEST_EQ(dns::to_string(dns::rr_type::a), "A");
    BOOST_TEST_EQ(dns::to_string(dns::rr_class::in), "IN");
    BOOST_TEST_EQ(dns::to_string(dns::rcode::noerror), "NOERROR");
    BOOST_TEST_EQ(dns::to_string(dns::opcode::query), "QUERY");

    std::vector<unsigned char> wire;
    BOOST_TEST(!dns::encode_name("example.com", wire));
    BOOST_TEST(!dns::validate_name("example.com"));
    std::string text;
    BOOST_TEST(dns::decode_name(wire, 0, text).has_value());
    BOOST_TEST(dns::skip_name(wire, 0).has_value());
    BOOST_TEST(dns::name_equal(text, "EXAMPLE.COM."));
    BOOST_TEST(dns::canonical_name("A.B").has_value());

    auto q = dns::encode_query(1, "example.com", dns::rr_type::a);
    BOOST_TEST(q.has_value());
    BOOST_TEST(dns::decode_header(*q).has_value());
    dns::encoder e;
    BOOST_TEST(!e.question("example.com", dns::rr_type::a));
    BOOST_TEST(!e.opt(1232));
    auto bytes = e.finish();
    BOOST_TEST(bytes.has_value());
    auto m = dns::message_view::parse(*bytes);
    BOOST_TEST(m.has_value());
    BOOST_TEST(m->response_code() == dns::rcode::noerror);
    BOOST_TEST(m->opt().has_value());
    for (dns::question_view qv : m->questions()) {
        BOOST_TEST_EQ(qv.name(), "example.com");
        BOOST_TEST_EQ(qv.to_question().name, "example.com");
    }
    for (dns::record r : m->additional()) {
        BOOST_TEST_EQ(r.name(), ".");
    }
    BOOST_TEST(m->records(dns::section::answer).empty());

    dns::encoder typed;
    BOOST_TEST(!typed.question("example.com", dns::rr_type::a));
    BOOST_TEST(
        !typed.answer("example.com", 60, dns::a{boost::asio::ip::make_address_v4("192.0.2.1")}));
    BOOST_TEST(
        !typed.answer("example.com", 60, dns::aaaa{boost::asio::ip::make_address_v6("::1")}));
    BOOST_TEST(!typed.answer("example.com", 60, dns::cname{"a.example.com"}));
    BOOST_TEST(!typed.answer("example.com", 60, dns::ns{"ns.example.com"}));
    BOOST_TEST(!typed.answer("example.com", 60, dns::ptr{"p.example.com"}));
    BOOST_TEST(!typed.answer("example.com", 60, dns::mx{10, "mx.example.com"}));
    BOOST_TEST(!typed.answer("example.com", 60, dns::txt{{"text"}}));
    BOOST_TEST(!typed.answer("example.com", 60, dns::srv{1, 2, 3, "srv.example.com"}));
    BOOST_TEST(!typed.answer("example.com", 60, dns::soa{"m", "r", 1, 2, 3, 4, 5}));
    BOOST_TEST(!typed.answer("example.com", 60, dns::caa{0, "issue", "ca.example"}));
    BOOST_TEST(!typed.opt(dns::opt{}));
    auto tb = typed.finish();
    BOOST_TEST(tb.has_value());
    auto tm = dns::message_view::parse(*tb);
    BOOST_TEST(tm.has_value());
    for (dns::record r : tm->answers()) {
        switch (r.type()) {
        case dns::rr_type::a:
            BOOST_TEST(r.as<dns::a>().has_value());
            break;
        case dns::rr_type::aaaa:
            BOOST_TEST(r.as<dns::aaaa>().has_value());
            break;
        case dns::rr_type::cname:
            BOOST_TEST(r.as<dns::cname>().has_value());
            break;
        case dns::rr_type::ns:
            BOOST_TEST(r.as<dns::ns>().has_value());
            break;
        case dns::rr_type::ptr:
            BOOST_TEST(r.as<dns::ptr>().has_value());
            break;
        case dns::rr_type::mx:
            BOOST_TEST(r.as<dns::mx>().has_value());
            break;
        case dns::rr_type::txt:
            BOOST_TEST(r.as<dns::txt>().has_value());
            break;
        case dns::rr_type::srv:
            BOOST_TEST(r.as<dns::srv>().has_value());
            break;
        case dns::rr_type::soa:
            BOOST_TEST(r.as<dns::soa>().has_value());
            break;
        case dns::rr_type::caa:
            BOOST_TEST(r.as<dns::caa>().has_value());
            break;
        default:
            BOOST_ERROR("unexpected type");
        }
    }
    BOOST_TEST(tm->opt()->as<dns::opt>().has_value());

    dns::hosts_table hosts = dns::parse_hosts("127.0.0.1 localhost\n");
    BOOST_TEST_EQ(hosts.find("localhost").size(), 1u);
    BOOST_TEST(hosts.find_name(boost::asio::ip::make_address("127.0.0.1")).has_value());
    dns::hosts_entry entry;
    entry.address = boost::asio::ip::make_address("10.0.0.1");
    entry.names = {"box"};
    BOOST_TEST(hosts.add(entry));
    hosts.clear();
    dns::config c = dns::parse_resolv_conf("nameserver 10.0.0.1\n");
    BOOST_TEST_EQ(dns::to_string(c.nameservers.at(0)), "10.0.0.1:53");
    dns::apply_resolver_options(c, "ndots:3");
    BOOST_TEST_EQ(c.ndots, 3);

    return boost::report_errors();
}
