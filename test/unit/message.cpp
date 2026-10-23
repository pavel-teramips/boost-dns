//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#include <boost/dns/encoder.hpp>
#include <boost/dns/message.hpp>
#include <boost/dns/name.hpp>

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

static bool equal(boost::span<const unsigned char> s, const bytes& v)
{
    return bytes(s.begin(), s.end()) == v;
}

// A realistic reply built with the encoder: a CNAME chain, two addresses, an
// SOA in authority and an OPT in additional.
static bytes build_reply()
{
    dns::header h;
    h.id = 0x4242;
    h.response = true;
    h.recursion_desired = true;
    h.recursion_available = true;
    h.response_code = dns::rcode::noerror;
    dns::encoder e(h);
    BOOST_TEST(!e.question("www.example.com", dns::rr_type::a));
    bytes cname_rdata; // "web.example.com", uncompressed inside RDATA for this test
    cname_rdata = b({3, 'w', 'e', 'b', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0});
    BOOST_TEST(
        !e.answer("www.example.com", dns::rr_type::cname, dns::rr_class::in, 3600, cname_rdata));
    BOOST_TEST(
        !e.answer("web.example.com", dns::rr_type::a, dns::rr_class::in, 60, b({192, 0, 2, 1})));
    BOOST_TEST(
        !e.answer("WEB.example.com", dns::rr_type::a, dns::rr_class::in, 60, b({192, 0, 2, 2})));
    BOOST_TEST(!e.authority("example.com", dns::rr_type::ns, dns::rr_class::in, 86400,
                            b({2, 'n', 's', 0xC0, 16})));
    BOOST_TEST(!e.additional("ns.example.com", dns::rr_type::aaaa, dns::rr_class::in, 60,
                             bytes(16, 0x20)));
    BOOST_TEST(!e.opt(4096, true, 0, 0));
    auto r = e.finish();
    BOOST_TEST(r.has_value());
    return r.has_value() ? *r : bytes();
}

static void test_parse_reply()
{
    const bytes reply = build_reply();
    auto parsed = dns::message_view::parse(reply);
    BOOST_TEST(parsed.has_value());
    if (!parsed.has_value()) {
        return;
    }
    const dns::message_view m = *parsed;
    BOOST_TEST_EQ(m.size(), reply.size());
    BOOST_TEST(equal(m.data(), reply));

    const dns::header h = m.header();
    BOOST_TEST_EQ(h.id, 0x4242);
    BOOST_TEST(h.response);
    BOOST_TEST(h.recursion_available);
    BOOST_TEST(!h.truncated);
    BOOST_TEST_EQ(h.question_count, 1);
    BOOST_TEST_EQ(h.answer_count, 3);
    BOOST_TEST_EQ(h.authority_count, 1);
    BOOST_TEST_EQ(h.additional_count, 2);
    BOOST_TEST(m.response_code() == dns::rcode::noerror);

    // Questions.
    BOOST_TEST_EQ(m.questions().size(), 1u);
    BOOST_TEST(!m.questions().empty());
    std::size_t n = 0;
    for (dns::question_view q : m.questions()) {
        BOOST_TEST_EQ(q.name(), "www.example.com");
        BOOST_TEST(q.type() == dns::rr_type::a);
        BOOST_TEST(q.class_() == dns::rr_class::in);
        BOOST_TEST_EQ(q.offset(), 12u);
        dns::question owned = q.to_question();
        BOOST_TEST_EQ(owned.name, "www.example.com");
        BOOST_TEST(owned.type == dns::rr_type::a);
        ++n;
    }
    BOOST_TEST_EQ(n, 1u);

    // Answers, in order, with compressed owner names decoded and case kept.
    BOOST_TEST_EQ(m.answers().size(), 3u);
    std::vector<dns::record> answers(m.answers().begin(), m.answers().end());
    BOOST_TEST_EQ(answers.size(), 3u);
    if (answers.size() == 3) {
        BOOST_TEST_EQ(answers[0].name(), "www.example.com");
        BOOST_TEST(answers[0].type() == dns::rr_type::cname);
        BOOST_TEST(answers[0].class_() == dns::rr_class::in);
        BOOST_TEST_EQ(answers[0].ttl(), 3600u);
        BOOST_TEST_EQ(answers[0].rdata().size(), 17u);
        BOOST_TEST_EQ(answers[0].offset(), 12u + 17u + 4u);
        BOOST_TEST_EQ(answers[0].rdata_offset(), answers[0].offset() + 2u + 10u);
        BOOST_TEST(equal(answers[0].message(), reply));

        BOOST_TEST_EQ(answers[1].name(), "web.example.com");
        BOOST_TEST(answers[1].type() == dns::rr_type::a);
        BOOST_TEST_EQ(answers[1].ttl(), 60u);
        BOOST_TEST(equal(answers[1].rdata(), b({192, 0, 2, 1})));

        // The encoder compressed "WEB.example.com" onto the earlier spelling,
        // so the decoded name carries that spelling; the DNS does not care.
        BOOST_TEST(dns::name_equal(answers[2].name(), "WEB.example.com"));
        BOOST_TEST_EQ(answers[2].name(), "web.example.com");
        BOOST_TEST(equal(answers[2].rdata(), b({192, 0, 2, 2})));
    }

    // Authority and additional.
    BOOST_TEST_EQ(m.authority().size(), 1u);
    dns::record ns = *m.authority().begin();
    BOOST_TEST_EQ(ns.name(), "example.com");
    BOOST_TEST(ns.type() == dns::rr_type::ns);
    BOOST_TEST_EQ(ns.ttl(), 86400u);
    BOOST_TEST(equal(ns.rdata(), b({2, 'n', 's', 0xC0, 16})));

    BOOST_TEST_EQ(m.additional().size(), 2u);
    auto it = m.additional().begin();
    BOOST_TEST(it != m.additional().end());
    BOOST_TEST_EQ((*it).name(), "ns.example.com");
    BOOST_TEST((*it).type() == dns::rr_type::aaaa);
    BOOST_TEST_EQ((*it).rdata().size(), 16u);
    auto copy = it++;
    BOOST_TEST(copy != it);
    BOOST_TEST((*it).type() == dns::rr_type::opt);
    BOOST_TEST_EQ((*it).name(), ".");
    BOOST_TEST_EQ(static_cast<unsigned>((*it).class_()), 4096u);
    BOOST_TEST_EQ((*it).ttl(), 0x00008000u);
    BOOST_TEST_EQ((*it).rdata().size(), 0u);
    ++it;
    BOOST_TEST(it == m.additional().end());

    BOOST_TEST(m.records(dns::section::answer).size() == 3u);
    BOOST_TEST(m.records(dns::section::additional).size() == 2u);

    // OPT accessor.
    auto opt = m.opt();
    BOOST_TEST(opt.has_value());
    if (opt.has_value()) {
        BOOST_TEST(opt->type() == dns::rr_type::opt);
        BOOST_TEST_EQ(static_cast<unsigned>(opt->class_()), 4096u);
    }

    // The view is a value: copies are independent and still valid.
    dns::message_view m2 = m;
    BOOST_TEST_EQ(m2.answers().size(), 3u);

    BOOST_TEST_EQ(m.parsed_size(), reply.size());

    // Trailing bytes are not parsed but stay part of the datagram.
    bytes padded = reply;
    padded.insert(padded.end(), {0xDE, 0xAD, 0xBE, 0xEF});
    auto p2 = dns::message_view::parse(padded);
    BOOST_TEST(p2.has_value());
    if (p2.has_value()) {
        BOOST_TEST_EQ(p2->size(), padded.size());
        BOOST_TEST_EQ(p2->parsed_size(), reply.size());
        BOOST_TEST(equal(p2->data(), padded));
    }

    // A pointer may land on a label that extends past the last record (found
    // by fuzzing). Record 1 carries RDATA whose first byte, 20, reads as a
    // label length; record 2's owner points at it. The label then covers the
    // rest of record 1, all of record 2 and five trailing bytes, and ends at a
    // zero in the trailing bytes. The accessors must decode it against the
    // whole datagram, not just the parsed part.
    {
        bytes m3 = b({0,    0,   0,   0,   0,   1, 0, 2, 0, 0, 0, 0, // header
                      1,    'a', 0,   0,   1,   0, 1,                // question "a" A IN
                      0xC0, 12,  0,   1,   0,   1, 0, 0, 0, 0, 0, 4, 20, 'x', 'y', 'z', // record 1
                      0xC0, 31,  0,   1,   0,   1, 0, 0, 0, 0, 0, 0, // record 2, owner -> 31
                      'q',  'q', 'q', 'q', 'q', 0});                 // trailing
        auto p3 = dns::message_view::parse(m3);
        BOOST_TEST(p3.has_value());
        if (p3.has_value()) {
            BOOST_TEST_EQ(p3->parsed_size(), 47u);
            BOOST_TEST_EQ(p3->size(), 53u);
            BOOST_TEST_EQ(p3->answers().size(), 2u);
            auto it3 = p3->answers().begin();
            BOOST_TEST_EQ((*it3).name(), "a");
            ++it3;
            BOOST_TEST_EQ((*it3).name(), "xyz\\192\\031\\000\\001\\000\\001\\000\\000\\000"
                                         "\\000\\000\\000qqqqq");
            ++it3;
            BOOST_TEST(it3 == p3->answers().end());
        }
        // Without the trailing zero the label has no terminator: malformed.
        m3.pop_back();
        BOOST_TEST(dns::message_view::parse(m3).has_error());
    }
}

static void test_minimal_and_extended_rcode()
{
    // A bare header with zero counts is a complete message.
    const bytes bare = b({0, 1, 0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0});
    auto m = dns::message_view::parse(bare);
    BOOST_TEST(m.has_value());
    if (m.has_value()) {
        BOOST_TEST(m->questions().empty());
        BOOST_TEST(m->answers().empty());
        BOOST_TEST(m->authority().empty());
        BOOST_TEST(m->additional().empty());
        BOOST_TEST(m->answers().begin() == m->answers().end());
        BOOST_TEST(m->response_code() == dns::rcode::nxdomain);
        BOOST_TEST(!m->opt().has_value());
        BOOST_TEST_EQ(m->size(), 12u);
    }

    // OPT extended rcode: header 0 + extended 1 -> BADVERS (16).
    dns::encoder e;
    BOOST_TEST(!e.opt(1232, false, 1, 0));
    auto r = e.finish();
    BOOST_TEST(r.has_value());
    auto p = dns::message_view::parse(*r);
    BOOST_TEST(p.has_value());
    if (p.has_value()) {
        BOOST_TEST(p->header().response_code == dns::rcode::noerror);
        BOOST_TEST(p->response_code() == dns::rcode::badvers);
    }

    // Header rcode 3 with extended 0x12 -> 0x123.
    dns::header h;
    h.response_code = dns::rcode::nxdomain;
    dns::encoder e2(h);
    BOOST_TEST(!e2.opt(1232, false, 0x12, 0));
    auto r2 = e2.finish();
    auto p2 = dns::message_view::parse(*r2);
    BOOST_TEST(p2.has_value());
    if (p2.has_value()) {
        BOOST_TEST_EQ(static_cast<unsigned>(p2->response_code()), 0x123u);
    }
}

static void test_malformed()
{
    struct row {
        const char* what;
        bytes m;
    };
    const bytes hdr_q1 = b({0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0});
    const bytes hdr_a1 = b({0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0});
    const bytes hdr_ar1 = b({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
    const bytes hdr_ar2 = b({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2});
    auto cat = [](const bytes& x, const bytes& y) {
        bytes out = x;
        out.insert(out.end(), y.begin(), y.end());
        return out;
    };
    const bytes name = b({1, 'a', 0});
    const row bad[] = {
        {"empty", {}},
        {"short header", b({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})},
        {"question count without question", hdr_q1},
        {"question name only", cat(hdr_q1, name)},
        {"question missing class byte", cat(hdr_q1, b({1, 'a', 0, 0, 1, 0}))},
        {"question with bad name", cat(hdr_q1, b({0x40, 0, 0, 1, 0, 1}))},
        {"question with forward pointer", cat(hdr_q1, b({0xC0, 20, 0, 1, 0, 1}))},
        {"answer count without record", hdr_a1},
        {"record fixed part short", cat(hdr_a1, b({1, 'a', 0, 0, 1, 0, 1, 0, 0, 0, 0, 0}))},
        {"record rdata runs past end",
         cat(hdr_a1, b({1, 'a', 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 5, 1, 2, 3, 4}))},
        {"record with bad owner name", cat(hdr_a1, b({64, 'a', 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0}))},
        {"second record missing", cat(b({0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0}),
                                      b({1, 'a', 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0}))},
        {"opt with non-root owner",
         cat(hdr_ar1, b({1, 'a', 0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0}))},
        {"opt in answer section", cat(hdr_a1, b({0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0}))},
        {"two opt records", cat(hdr_ar2, b({0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0, //
                                            0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0}))},
    };
    for (const row& r : bad) {
        auto p = dns::message_view::parse(r.m);
        BOOST_TEST(p.has_error());
        if (p.has_error()) {
            BOOST_TEST(p.error() == dns::error::malformed_reply);
        } else {
            BOOST_ERROR(r.what);
        }
    }

    // The same shapes, well-formed, parse.
    BOOST_TEST(dns::message_view::parse(cat(hdr_q1, b({1, 'a', 0, 0, 1, 0, 1}))).has_value());
    BOOST_TEST(dns::message_view::parse(
                   cat(hdr_a1, b({1, 'a', 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4})))
                   .has_value());
    BOOST_TEST(dns::message_view::parse(cat(hdr_a1, b({1, 'a', 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0})))
                   .has_value());
    BOOST_TEST(dns::message_view::parse(cat(hdr_ar1, b({0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0})))
                   .has_value());

    // A record may point into the question for its owner name, and a pointer
    // may land in the middle of a name.
    {
        bytes m = b({0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0});
        m.insert(m.end(), {3,   'w', 'w', 'w', 7,   'e', 'x', 'a', 'm', 'p', 'l',
                           'e', 3,   'c', 'o', 'm', 0,   0,   1,   0,   1});
        m.insert(m.end(), {0xC0, 16, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 10, 0, 0, 1});
        auto p = dns::message_view::parse(m);
        BOOST_TEST(p.has_value());
        if (p.has_value()) {
            BOOST_TEST_EQ((*p->answers().begin()).name(), "example.com");
        }
    }
}

int main()
{
    test_parse_reply();
    test_minimal_and_extended_rcode();
    test_malformed();
    return boost::report_errors();
}
