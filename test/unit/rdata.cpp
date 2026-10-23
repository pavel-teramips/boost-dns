//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#include <boost/dns/encoder.hpp>
#include <boost/dns/message.hpp>
#include <boost/dns/rdata.hpp>

#include <boost/asio/ip/address.hpp>
#include <boost/core/lightweight_test.hpp>

#include <initializer_list>
#include <string>
#include <vector>

namespace dns = boost::dns;
namespace ip = boost::asio::ip;

using bytes = std::vector<unsigned char>;

static bytes b(std::initializer_list<int> v)
{
    bytes out;
    for (int x : v) {
        out.push_back(static_cast<unsigned char>(x));
    }
    return out;
}

// A message holding one answer record with the given raw fields.
static bytes one_record(dns::rr_type type, const bytes& rdata)
{
    dns::encoder e;
    BOOST_TEST(!e.question("example.com", type));
    BOOST_TEST(!e.answer("example.com", type, dns::rr_class::in, 300, rdata));
    auto r = e.finish();
    BOOST_TEST(r.has_value());
    return r.has_value() ? *r : bytes();
}

static dns::record first_answer(const bytes& message)
{
    auto m = dns::message_view::parse(message);
    BOOST_TEST(m.has_value());
    return *m->answers().begin();
}

// Encodes a typed record, parses it back, and returns the decoded value.
template <class R>
static boost::system::result<R> round_trip(const R& value, bytes* wire = nullptr)
{
    dns::encoder e;
    BOOST_TEST(!e.question("example.com", R::type));
    boost::system::error_code ec = e.answer("example.com", 300, value);
    if (ec) {
        return ec;
    }
    auto bytes_r = e.finish();
    BOOST_TEST(bytes_r.has_value());
    if (wire) {
        *wire = *bytes_r;
    }
    // Keep the bytes alive for the view: copy into a static scratch.
    static std::vector<unsigned char> scratch;
    scratch = *bytes_r;
    return first_answer(scratch).as<R>();
}

static void test_addresses()
{
    // A: exactly four bytes.
    {
        auto r = first_answer(one_record(dns::rr_type::a, b({192, 0, 2, 7}))).as<dns::a>();
        BOOST_TEST(r.has_value());
        if (r.has_value()) {
            BOOST_TEST(r->address == ip::make_address_v4("192.0.2.7"));
        }
        // The instructive bug from the specification: an A record with RDLENGTH
        // other than 4 must be an error, never 0.0.0.0.
        for (const bytes& bad : {b({}), b({1, 2, 3}), b({1, 2, 3, 4, 5}), bytes(16, 0)}) {
            auto x = first_answer(one_record(dns::rr_type::a, bad)).as<dns::a>();
            BOOST_TEST(x.has_error());
            if (x.has_error()) {
                BOOST_TEST(x.error() == dns::error::malformed_reply);
            }
        }
        dns::a v;
        v.address = ip::make_address_v4("10.1.2.3");
        bytes wire;
        auto back = round_trip(v, &wire);
        BOOST_TEST(back.has_value() && back->address == v.address);
        BOOST_TEST(wire.size() >= 4 && bytes(wire.end() - 4, wire.end()) == b({10, 1, 2, 3}));
    }
    // AAAA: exactly sixteen bytes.
    {
        bytes rd = b({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
        auto r = first_answer(one_record(dns::rr_type::aaaa, rd)).as<dns::aaaa>();
        BOOST_TEST(r.has_value());
        if (r.has_value()) {
            BOOST_TEST(r->address == ip::make_address_v6("2001:db8::1"));
        }
        for (const bytes& bad : {b({}), b({1, 2, 3, 4}), bytes(15, 0), bytes(17, 0)}) {
            auto x = first_answer(one_record(dns::rr_type::aaaa, bad)).as<dns::aaaa>();
            BOOST_TEST(x.has_error() && x.error() == dns::error::malformed_reply);
        }
        dns::aaaa v;
        v.address = ip::make_address_v6("fe80::1");
        auto back = round_trip(v);
        BOOST_TEST(back.has_value() && back->address == v.address);
    }
    // Decoding as the wrong type is refused.
    {
        auto rec = first_answer(one_record(dns::rr_type::a, b({192, 0, 2, 7})));
        auto x = rec.as<dns::aaaa>();
        BOOST_TEST(x.has_error() && x.error() == dns::error::invalid_record);
        auto y = rec.as<dns::cname>();
        BOOST_TEST(y.has_error() && y.error() == dns::error::invalid_record);
    }
}

static void test_names()
{
    // CNAME with a compressed name pointing at the question.
    {
        dns::cname v;
        v.name = "web.example.com";
        bytes wire;
        auto back = round_trip(v, &wire);
        BOOST_TEST(back.has_value() && back->name == "web.example.com");
        // RDATA is "3 web" + pointer to offset 12 = 6 bytes, so the record is compressed.
        BOOST_TEST(wire.size() >= 2 && bytes(wire.end() - 2, wire.end()) == b({0xC0, 12}));
    }
    // NS and PTR likewise.
    {
        dns::ns v;
        v.name = "ns1.example.net";
        auto back = round_trip(v);
        BOOST_TEST(back.has_value() && back->name == "ns1.example.net");
        dns::ptr p;
        p.name = "host.example.com";
        auto pb = round_trip(p);
        BOOST_TEST(pb.has_value() && pb->name == "host.example.com");
    }
    // Malformed single-name RDATA.
    {
        // Bytes after the name.
        auto x = first_answer(one_record(dns::rr_type::cname, b({1, 'a', 0, 0}))).as<dns::cname>();
        BOOST_TEST(x.has_error() && x.error() == dns::error::malformed_reply);
        // Empty RDATA.
        x = first_answer(one_record(dns::rr_type::cname, b({}))).as<dns::cname>();
        BOOST_TEST(x.has_error() && x.error() == dns::error::malformed_reply);
        // Name that is not terminated inside RDATA: the following bytes in the
        // message would terminate it, which must not count.
        dns::encoder e;
        BOOST_TEST(!e.question("example.com", dns::rr_type::cname));
        BOOST_TEST(
            !e.answer("example.com", dns::rr_type::cname, dns::rr_class::in, 1, b({1, 'a'})));
        BOOST_TEST(!e.answer(".", dns::rr_type::cname, dns::rr_class::in, 1, b({0})));
        auto m = e.finish();
        auto rec = first_answer(*m);
        auto y = rec.as<dns::cname>();
        BOOST_TEST(y.has_error() && y.error() == dns::error::malformed_reply);
        // A compression pointer inside RDATA that points at itself: RDATA sits
        // at offset 41 (12 header + 17 question + 2 owner pointer + 10 fixed).
        x = first_answer(one_record(dns::rr_type::cname, b({0xC0, 41}))).as<dns::cname>();
        BOOST_TEST(x.has_error() && x.error() == dns::error::malformed_reply);
        // Whereas a pointer back into the header decodes to whatever is there
        // (a zero byte: the root), which is well-formed if useless.
        x = first_answer(one_record(dns::rr_type::cname, b({0xC0, 2}))).as<dns::cname>();
        BOOST_TEST(x.has_value() && x->name == ".");
    }
}

static void test_mx_srv_soa()
{
    {
        dns::mx v;
        v.preference = 10;
        v.exchange = "mail.example.com";
        auto back = round_trip(v);
        BOOST_TEST(back.has_value());
        if (back.has_value()) {
            BOOST_TEST_EQ(back->preference, 10);
            BOOST_TEST_EQ(back->exchange, "mail.example.com");
        }
        for (const bytes& bad : {b({}), b({0, 10}), b({0, 10, 1, 'a', 0, 0})}) {
            auto x = first_answer(one_record(dns::rr_type::mx, bad)).as<dns::mx>();
            BOOST_TEST(x.has_error() && x.error() == dns::error::malformed_reply);
        }
        auto ok = first_answer(one_record(dns::rr_type::mx, b({0, 5, 0}))).as<dns::mx>();
        BOOST_TEST(ok.has_value() && ok->preference == 5 && ok->exchange == ".");
    }
    {
        dns::srv v;
        v.priority = 1;
        v.weight = 2;
        v.port = 5060;
        v.target = "sip.example.com";
        bytes wire;
        auto back = round_trip(v, &wire);
        BOOST_TEST(back.has_value());
        if (back.has_value()) {
            BOOST_TEST_EQ(back->priority, 1);
            BOOST_TEST_EQ(back->weight, 2);
            BOOST_TEST_EQ(back->port, 5060);
            BOOST_TEST_EQ(back->target, "sip.example.com");
        }
        // The target is never compressed (RFC 2782): the record ends with the full name.
        const bytes full =
            b({3, 's', 'i', 'p', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0});
        BOOST_TEST(wire.size() >= full.size() &&
                   bytes(wire.end() - static_cast<std::ptrdiff_t>(full.size()), wire.end()) ==
                       full);
        for (const bytes& bad : {b({}), b({0, 1, 0, 2, 0, 3}), b({0, 1, 0, 2, 0, 3, 1, 'a'}),
                                 b({0, 1, 0, 2, 0, 3, 0, 0})}) {
            auto x = first_answer(one_record(dns::rr_type::srv, bad)).as<dns::srv>();
            BOOST_TEST(x.has_error() && x.error() == dns::error::malformed_reply);
        }
    }
    {
        dns::soa v;
        v.mname = "ns1.example.com";
        v.rname = "hostmaster.example.com";
        v.serial = 2026102301;
        v.refresh = 7200;
        v.retry = 3600;
        v.expire = 1209600;
        v.minimum = 300;
        auto back = round_trip(v);
        BOOST_TEST(back.has_value());
        if (back.has_value()) {
            BOOST_TEST_EQ(back->mname, "ns1.example.com");
            BOOST_TEST_EQ(back->rname, "hostmaster.example.com");
            BOOST_TEST_EQ(back->serial, 2026102301u);
            BOOST_TEST_EQ(back->refresh, 7200u);
            BOOST_TEST_EQ(back->retry, 3600u);
            BOOST_TEST_EQ(back->expire, 1209600u);
            BOOST_TEST_EQ(back->minimum, 300u);
        }
        bytes short_soa = b({1, 'a', 0, 1, 'b', 0});
        short_soa.insert(short_soa.end(), 19, 0);
        bytes long_soa = b({1, 'a', 0, 1, 'b', 0});
        long_soa.insert(long_soa.end(), 21, 0);
        for (const bytes& bad : {b({}), b({0}), b({0, 0}), short_soa, long_soa}) {
            auto x = first_answer(one_record(dns::rr_type::soa, bad)).as<dns::soa>();
            BOOST_TEST(x.has_error() && x.error() == dns::error::malformed_reply);
        }
    }
}

static void test_txt_caa()
{
    {
        dns::txt v;
        v.strings = {"v=spf1 -all", "", std::string(255, 'x')};
        auto back = round_trip(v);
        BOOST_TEST(back.has_value());
        if (back.has_value()) {
            BOOST_TEST(back->strings == v.strings);
        }
        auto raw =
            first_answer(one_record(dns::rr_type::txt, b({2, 'h', 'i', 0, 1, '!'}))).as<dns::txt>();
        BOOST_TEST(raw.has_value());
        if (raw.has_value()) {
            BOOST_TEST_EQ(raw->strings.size(), 3u);
            BOOST_TEST_EQ(raw->strings[0], "hi");
            BOOST_TEST_EQ(raw->strings[1], "");
            BOOST_TEST_EQ(raw->strings[2], "!");
        }
        for (const bytes& bad : {b({}), b({3, 'a', 'b'}), b({1, 'a', 2, 'b'})}) {
            auto x = first_answer(one_record(dns::rr_type::txt, bad)).as<dns::txt>();
            BOOST_TEST(x.has_error() && x.error() == dns::error::malformed_reply);
        }
        // Encoding limits.
        dns::txt empty;
        BOOST_TEST(round_trip(empty).has_error());
        BOOST_TEST(round_trip(empty).error() == dns::error::invalid_record);
        dns::txt too_long;
        too_long.strings = {std::string(256, 'x')};
        BOOST_TEST(round_trip(too_long).error() == dns::error::invalid_record);
    }
    {
        dns::caa v;
        v.flags = 128;
        v.tag = "issue";
        v.value = "ca.example.net; account=12345";
        auto back = round_trip(v);
        BOOST_TEST(back.has_value());
        if (back.has_value()) {
            BOOST_TEST_EQ(back->flags, 128);
            BOOST_TEST_EQ(back->tag, "issue");
            BOOST_TEST_EQ(back->value, "ca.example.net; account=12345");
        }
        auto empty_value =
            first_answer(one_record(dns::rr_type::caa, b({0, 5, 'i', 's', 's', 'u', 'e'})))
                .as<dns::caa>();
        BOOST_TEST(empty_value.has_value() && empty_value->value.empty());
        for (const bytes& bad :
             {b({}), b({0}), b({0, 0, 'x'}), b({0, 6, 'i', 's', 's', 'u', 'e'})}) {
            auto x = first_answer(one_record(dns::rr_type::caa, bad)).as<dns::caa>();
            BOOST_TEST(x.has_error() && x.error() == dns::error::malformed_reply);
        }
        dns::caa no_tag;
        no_tag.value = "x";
        BOOST_TEST(round_trip(no_tag).error() == dns::error::invalid_record);
        dns::caa long_tag;
        long_tag.tag = std::string(256, 't');
        BOOST_TEST(round_trip(long_tag).error() == dns::error::invalid_record);
    }
}

static void test_opt()
{
    dns::opt v;
    v.udp_payload = 4096;
    v.extended_rcode = 0;
    v.version = 0;
    v.dnssec_ok = true;
    v.flags = 0;
    dns::edns_option cookie;
    cookie.code = 10;
    cookie.data = b({1, 2, 3, 4, 5, 6, 7, 8});
    dns::edns_option padding;
    padding.code = 12;
    padding.data = bytes(5, 0);
    v.options = {cookie, padding};

    dns::header h;
    h.id = 9;
    dns::encoder e(h);
    BOOST_TEST(!e.question("example.com", dns::rr_type::a));
    BOOST_TEST(!e.opt(v));
    auto wire = e.finish();
    BOOST_TEST(wire.has_value());
    auto m = dns::message_view::parse(*wire);
    BOOST_TEST(m.has_value());
    auto o = m->opt();
    BOOST_TEST(o.has_value());
    if (o.has_value()) {
        auto d = o->as<dns::opt>();
        BOOST_TEST(d.has_value());
        if (d.has_value()) {
            BOOST_TEST_EQ(d->udp_payload, 4096);
            BOOST_TEST_EQ(d->extended_rcode, 0);
            BOOST_TEST_EQ(d->version, 0);
            BOOST_TEST(d->dnssec_ok);
            BOOST_TEST_EQ(d->flags, 0x8000);
            BOOST_TEST_EQ(d->options.size(), 2u);
            if (d->options.size() == 2) {
                BOOST_TEST_EQ(d->options[0].code, 10);
                BOOST_TEST(d->options[0].data == cookie.data);
                BOOST_TEST_EQ(d->options[1].code, 12);
                BOOST_TEST_EQ(d->options[1].data.size(), 5u);
            }
        }
        BOOST_TEST_EQ(o->rdata().size(), 4u + 8u + 4u + 5u);
    }

    // Extended rcode and version through the simple overload.
    dns::encoder e2;
    BOOST_TEST(!e2.opt(512, false, 1, 0));
    auto w2 = e2.finish();
    auto m2 = dns::message_view::parse(*w2);
    auto d2 = m2->opt()->as<dns::opt>();
    BOOST_TEST(d2.has_value());
    if (d2.has_value()) {
        BOOST_TEST_EQ(d2->udp_payload, 512);
        BOOST_TEST_EQ(d2->extended_rcode, 1);
        BOOST_TEST(!d2->dnssec_ok);
        BOOST_TEST(d2->options.empty());
    }

    // Malformed option lists.
    auto opt_message = [](const bytes& rdata) {
        dns::encoder x;
        BOOST_TEST(!x.additional(".", dns::rr_type::opt, dns::rr_class(1232), 0, rdata));
        return *x.finish();
    };
    for (const bytes& bad : {b({0}), b({0, 10, 0}), b({0, 10, 0, 2, 1}), b({0, 10, 0, 1, 1, 0})}) {
        const bytes msg = opt_message(bad);
        auto pm = dns::message_view::parse(msg);
        BOOST_TEST(pm.has_value());
        auto x = pm->opt()->as<dns::opt>();
        BOOST_TEST(x.has_error() && x.error() == dns::error::malformed_reply);
    }
    {
        const bytes msg = opt_message(b({0, 10, 0, 1, 1}));
        auto pm = dns::message_view::parse(msg);
        auto x = pm->opt()->as<dns::opt>();
        BOOST_TEST(x.has_value() && x->options.size() == 1 && x->options[0].data == b({1}));
    }
}

int main()
{
    test_addresses();
    test_names();
    test_mx_srv_soa();
    test_txt_caa();
    test_opt();
    return boost::report_errors();
}
