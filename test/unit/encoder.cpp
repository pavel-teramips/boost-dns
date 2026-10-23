//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#include <boost/dns/encoder.hpp>
#include <boost/dns/message.hpp>

#include <boost/core/lightweight_test.hpp>

#include <initializer_list>
#include <string>
#include <vector>

namespace dns = boost::dns;

using bytes = std::vector<unsigned char>;

static bytes b(std::initializer_list<int> v)
{
    bytes out;
    for (int x : v) {
        out.push_back(static_cast<unsigned char>(x));
    }
    return out;
}

static void test_header()
{
    dns::header h;
    h.id = 0xBEEF;
    h.response = true;
    h.op = dns::opcode::status;
    h.authoritative = true;
    h.truncated = true;
    h.recursion_desired = true;
    h.recursion_available = true;
    h.authentic_data = true;
    h.checking_disabled = true;
    h.response_code = dns::rcode::refused;
    h.question_count = 1;
    h.answer_count = 2;
    h.authority_count = 3;
    h.additional_count = 4;

    bytes out = b({0xAA});
    dns::encode_header(h, out);
    // flags: QR=1 opcode=2 AA=1 TC=1 RD=1 RA=1 Z=0 AD=1 CD=1 rcode=5 -> 1 0010 1 1 1 1 0 1 1 0101
    BOOST_TEST(out == b({0xAA, 0xBE, 0xEF, 0x97, 0xB5, 0, 1, 0, 2, 0, 3, 0, 4}));

    auto d = dns::decode_header(boost::span<const unsigned char>(out.data() + 1, out.size() - 1));
    BOOST_TEST(d.has_value());
    if (d.has_value()) {
        BOOST_TEST_EQ(d->id, 0xBEEF);
        BOOST_TEST(d->response);
        BOOST_TEST(d->op == dns::opcode::status);
        BOOST_TEST(d->authoritative);
        BOOST_TEST(d->truncated);
        BOOST_TEST(d->recursion_desired);
        BOOST_TEST(d->recursion_available);
        BOOST_TEST(d->authentic_data);
        BOOST_TEST(d->checking_disabled);
        BOOST_TEST(d->response_code == dns::rcode::refused);
        BOOST_TEST_EQ(d->question_count, 1);
        BOOST_TEST_EQ(d->answer_count, 2);
        BOOST_TEST_EQ(d->authority_count, 3);
        BOOST_TEST_EQ(d->additional_count, 4);
    }

    // The reserved Z bit is ignored on input and never set on output.
    const bytes z = b({0, 0, 0x00, 0x40, 0, 0, 0, 0, 0, 0, 0, 0});
    auto dz = dns::decode_header(z);
    BOOST_TEST(dz.has_value());
    bytes again;
    dns::encode_header(*dz, again);
    BOOST_TEST(again == b({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}));

    // Short input.
    BOOST_TEST(dns::decode_header(b({})).has_error());
    BOOST_TEST(dns::decode_header(b({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})).has_error());
    BOOST_TEST(dns::decode_header(b({1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})).has_value());
}

static void test_query()
{
    // dig +norecurse-free standard query: id 0x1234, RD, one question, OPT with 1232.
    auto q = dns::encode_query(0x1234, "example.com", dns::rr_type::a);
    BOOST_TEST(q.has_value());
    if (q.has_value()) {
        BOOST_TEST(*q == b({0x12, 0x34, 0x01, 0x00, 0,    1,   0,   0,   0, 0,   0,   1,      //
                            7,    'e',  'x',  'a',  'm',  'p', 'l', 'e', 3, 'c', 'o', 'm', 0, //
                            0,    1,    0,    1,                                              //
                            0,    0,    41,   0x04, 0xD0, 0,   0,   0,   0, 0,   0}));
    }

    dns::query_options opts;
    opts.edns0 = false;
    q = dns::encode_query(7, "a", dns::rr_type::aaaa, opts);
    BOOST_TEST(q.has_value());
    if (q.has_value()) {
        BOOST_TEST(*q == b({0, 7, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 0, 0, 28, 0, 1}));
    }

    opts.edns0 = true;
    opts.udp_payload = 4096;
    opts.dnssec_ok = true;
    opts.checking_disabled = true;
    opts.recursion_desired = false;
    dns::question qq;
    qq.name = ".";
    qq.type = dns::rr_type::ns;
    qq.class_ = dns::rr_class::ch;
    q = dns::encode_query(0xFFFF, qq, opts);
    BOOST_TEST(q.has_value());
    if (q.has_value()) {
        BOOST_TEST(*q == b({0xFF, 0xFF, 0x00, 0x10, 0,    1, 0, 0,    0, 0, 0, 1, //
                            0,    0,    2,    0,    3,                            //
                            0,    0,    41,   0x10, 0x00, 0, 0, 0x80, 0, 0, 0}));
    }

    // Invalid names are reported, not encoded.
    q = dns::encode_query(1, "a..b", dns::rr_type::a);
    BOOST_TEST(q.has_error() && q.error() == dns::error::invalid_name);
    q = dns::encode_query(1, std::string(64, 'x'), dns::rr_type::a);
    BOOST_TEST(q.has_error() && q.error() == dns::error::invalid_name);
    std::string l63(63, 'a');
    q = dns::encode_query(1, l63 + "." + l63 + "." + l63 + "." + std::string(62, 'b'),
                          dns::rr_type::a);
    BOOST_TEST(q.has_error() && q.error() == dns::error::name_too_long);
}

static void test_compression()
{
    dns::header h;
    h.id = 1;
    h.response = true;
    dns::encoder e(h);
    BOOST_TEST(!e.question("www.example.com", dns::rr_type::a));
    const bytes rd = b({192, 0, 2, 1});
    // Same owner: a pointer to offset 12.
    BOOST_TEST(!e.answer("www.example.com", dns::rr_type::a, dns::rr_class::in, 60, rd));
    // A suffix, in different case: "mail" literal then a pointer to "example.com" (offset 16).
    BOOST_TEST(!e.answer("MAIL.Example.COM", dns::rr_type::a, dns::rr_class::in, 60, rd));
    // An unrelated name is written in full and becomes a target itself.
    BOOST_TEST(!e.authority("example.org", dns::rr_type::ns, dns::rr_class::in, 60, rd));
    BOOST_TEST(!e.additional("ns.example.org", dns::rr_type::a, dns::rr_class::in, 60, rd));
    // The root is never compressed.
    BOOST_TEST(!e.additional(".", dns::rr_type::ns, dns::rr_class::in, 60, rd));

    dns::header now = e.current_header();
    BOOST_TEST_EQ(now.question_count, 1);
    BOOST_TEST_EQ(now.answer_count, 2);
    BOOST_TEST_EQ(now.authority_count, 1);
    BOOST_TEST_EQ(now.additional_count, 2);

    auto r = e.finish();
    BOOST_TEST(r.has_value());
    if (!r.has_value()) {
        return;
    }
    bytes expect = b({0, 1, 0x80, 0x00, 0, 1, 0, 2, 0, 1, 0, 2});
    bytes www = b({3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0});
    expect.insert(expect.end(), www.begin(), www.end()); // offset 12..28
    expect.insert(expect.end(), {0, 1, 0, 1});           // question type/class
    expect.insert(expect.end(), {0xC0, 12});             // www.example.com
    expect.insert(expect.end(), {0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1});
    expect.insert(expect.end(), {4, 'M', 'A', 'I', 'L', 0xC0, 16}); // MAIL + example.com
    expect.insert(expect.end(), {0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1});
    const std::size_t org_offset = expect.size();
    expect.insert(expect.end(), {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'o', 'r', 'g', 0});
    expect.insert(expect.end(), {0, 2, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1});
    expect.insert(expect.end(), {2, 'n', 's', 0xC0, static_cast<unsigned char>(org_offset)});
    expect.insert(expect.end(), {0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1});
    expect.insert(expect.end(), {0});
    expect.insert(expect.end(), {0, 2, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1});
    BOOST_TEST(*r == expect);

    // finish() resets the encoder to a zeroed header and an empty compression table.
    BOOST_TEST_EQ(e.size(), 12u);
    BOOST_TEST_EQ(e.current_header().id, 0);
    BOOST_TEST(!e.current_header().response);
    BOOST_TEST(!e.question("www.example.com", dns::rr_type::a));
    BOOST_TEST_EQ(e.size(), 12u + 17u + 4u);
    BOOST_TEST_EQ(e.current_header().question_count, 1);
}

// A minimal typed record type exercising the rdata_writer primitives.
struct demo {
    static constexpr dns::rr_type type = dns::rr_type(65280);
    std::string name;
    std::string text;
    static boost::system::error_code encode(const demo& d, dns::rdata_writer& w)
    {
        if (auto ec = w.write_u16(0xABCD)) {
            return ec;
        }
        if (auto ec = w.write_name(d.name, true)) {
            return ec;
        }
        if (auto ec = w.write_character_string(d.text)) {
            return ec;
        }
        if (auto ec = w.write_u8(9)) {
            return ec;
        }
        if (auto ec = w.write_u32(0x01020304)) {
            return ec;
        }
        const unsigned char tail[2] = {0xEE, 0xFF};
        return w.write_bytes(tail);
    }
};

static void test_typed_and_sections()
{
    dns::encoder e;
    BOOST_TEST(!e.question("example.com", dns::rr_type(65280)));
    BOOST_TEST(!e.answer("example.com", 5, demo{"x.example.com", "hi"}));
    auto r = e.finish();
    BOOST_TEST(r.has_value());
    if (r.has_value()) {
        bytes expect = b({0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0});
        expect.insert(expect.end(), {7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0});
        expect.insert(expect.end(), {0xFF, 0x00, 0, 1});
        expect.insert(expect.end(), {0xC0, 12, 0xFF, 0x00, 0, 1, 0, 0, 0, 5});
        // rdlength = 2 + (1+1+2) + 3 + 1 + 4 + 2 = 16
        expect.insert(expect.end(), {0, 16, 0xAB, 0xCD, 1, 'x', 0xC0, 12, 2, 'h', 'i', 9, 1, 2, 3,
                                     4, 0xEE, 0xFF});
        BOOST_TEST(*r == expect);
    }

    // A character-string over 255 bytes cannot be written.
    BOOST_TEST(e.answer("example.com", 5, demo{"x", std::string(256, 'a')}) ==
               dns::error::message_too_large);
    BOOST_TEST(e.finish().has_error());

    // Errors are sticky: a bad name fails the record, the next append and finish().
    dns::encoder f;
    BOOST_TEST(f.answer("bad..name", dns::rr_type::a, dns::rr_class::in, 0, b({1, 2, 3, 4})) ==
               dns::error::invalid_name);
    BOOST_TEST(f.error() == dns::error::invalid_name);
    BOOST_TEST(f.answer("good", dns::rr_type::a, dns::rr_class::in, 0, b({1, 2, 3, 4})) ==
               dns::error::invalid_name);
    auto fr = f.finish();
    BOOST_TEST(fr.has_error() && fr.error() == dns::error::invalid_name);
    BOOST_TEST(!f.error()); // reset after finish()

    // The 65535-byte limit.
    dns::encoder g;
    const bytes big(65000, 0);
    BOOST_TEST(!g.answer("a", dns::rr_type::txt, dns::rr_class::in, 0, big));
    BOOST_TEST(g.answer("b", dns::rr_type::txt, dns::rr_class::in, 0, big) ==
               dns::error::message_too_large);
    BOOST_TEST(g.finish().has_error());
    dns::encoder g2;
    // 12 header + (1+1+1 name) + 10 fixed = 25; 65510 bytes of RDATA reach exactly 65535.
    BOOST_TEST(!g2.answer("a", dns::rr_type::txt, dns::rr_class::in, 0, bytes(65510, 0)));
    BOOST_TEST_EQ(g2.size(), 65535u);
    BOOST_TEST(g2.finish().has_value());
    dns::encoder g3;
    BOOST_TEST(g3.answer("a", dns::rr_type::txt, dns::rr_class::in, 0, bytes(65511, 0)) ==
               dns::error::message_too_large);

    // Names past offset 16383 are written in full and are never pointer targets.
    dns::encoder far;
    BOOST_TEST(!far.answer("a", dns::rr_type::txt, dns::rr_class::in, 0, bytes(16400, 0)));
    const std::size_t before = far.size();
    BOOST_TEST(!far.answer("far.example", dns::rr_type::txt, dns::rr_class::in, 0, b({})));
    BOOST_TEST(!far.answer("far.example", dns::rr_type::txt, dns::rr_class::in, 0, b({})));
    // Each of the last two records: 13-byte name + 10 bytes.
    BOOST_TEST_EQ(far.size(), before + 2 * (13 + 10));
    BOOST_TEST(far.finish().has_value());

    // set_header keeps the counts; set_truncated flips only TC.
    dns::encoder s;
    BOOST_TEST(!s.question("q", dns::rr_type::a));
    dns::header nh;
    nh.id = 42;
    nh.response = true;
    nh.response_code = dns::rcode::nxdomain;
    nh.question_count = 99;
    s.set_header(nh);
    s.set_truncated(true);
    dns::header got = s.current_header();
    BOOST_TEST_EQ(got.id, 42);
    BOOST_TEST(got.response);
    BOOST_TEST(got.truncated);
    BOOST_TEST(got.response_code == dns::rcode::nxdomain);
    BOOST_TEST_EQ(got.question_count, 1);
    s.set_truncated(false);
    BOOST_TEST(!s.current_header().truncated);
    BOOST_TEST(s.current_header().response);

    // OPT with extended rcode and version.
    dns::encoder o;
    BOOST_TEST(!o.opt(512, true, 1, 0));
    auto orr = o.finish();
    BOOST_TEST(orr.has_value());
    if (orr.has_value()) {
        BOOST_TEST(*orr == b({0, 0, 0,  0,    0,    0,    0,    0,    0,    0, 0, 1, //
                              0, 0, 41, 0x02, 0x00, 0x01, 0x00, 0x80, 0x00, 0, 0}));
    }
}

int main()
{
    test_header();
    test_query();
    test_compression();
    test_typed_and_sections();
    return boost::report_errors();
}
