//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// Fuzz target for the wire decoder. Every input is treated as a datagram:
// it is parsed, every section is walked, every record is decoded as its
// type, and what decodes is re-encoded and decoded again, which must give
// the same value. Any crash, sanitizer report or broken invariant is a bug.

#include <boost/dns/encoder.hpp>
#include <boost/dns/message.hpp>
#include <boost/dns/name.hpp>
#include <boost/dns/rdata.hpp>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace dns = boost::dns;

#define FUZZ_CHECK(cond)                                                                           \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "%s:%d: invariant failed: %s\n", __FILE__, __LINE__, #cond);      \
            std::abort();                                                                          \
        }                                                                                          \
    } while (false)

namespace {

// Names compare as the DNS compares them: compression may have rewritten a
// suffix in the spelling of an earlier name.
bool same(const dns::a& x, const dns::a& y)
{
    return x.address == y.address;
}
bool same(const dns::aaaa& x, const dns::aaaa& y)
{
    return x.address == y.address;
}
bool same(const dns::cname& x, const dns::cname& y)
{
    return dns::name_equal(x.name, y.name);
}
bool same(const dns::ns& x, const dns::ns& y)
{
    return dns::name_equal(x.name, y.name);
}
bool same(const dns::ptr& x, const dns::ptr& y)
{
    return dns::name_equal(x.name, y.name);
}
bool same(const dns::mx& x, const dns::mx& y)
{
    return x.preference == y.preference && dns::name_equal(x.exchange, y.exchange);
}
bool same(const dns::txt& x, const dns::txt& y)
{
    return x.strings == y.strings;
}
bool same(const dns::srv& x, const dns::srv& y)
{
    return x.priority == y.priority && x.weight == y.weight && x.port == y.port &&
           dns::name_equal(x.target, y.target);
}
bool same(const dns::soa& x, const dns::soa& y)
{
    return dns::name_equal(x.mname, y.mname) && dns::name_equal(x.rname, y.rname) &&
           x.serial == y.serial && x.refresh == y.refresh && x.retry == y.retry &&
           x.expire == y.expire && x.minimum == y.minimum;
}
bool same(const dns::caa& x, const dns::caa& y)
{
    return x.flags == y.flags && x.tag == y.tag && x.value == y.value;
}

// A decoded name must encode, and decode back to the same text.
void check_name_round_trip(const std::string& name)
{
    std::vector<unsigned char> wire;
    FUZZ_CHECK(!dns::encode_name(name, wire));
    FUZZ_CHECK(wire.size() <= dns::max_name_length);
    std::string again;
    auto end = dns::decode_name(wire, 0, again);
    FUZZ_CHECK(end.has_value() && *end == wire.size());
    FUZZ_CHECK(again == name);
    FUZZ_CHECK(dns::name_equal(name, again));
}

// A record that decodes as R must survive encoding and decoding unchanged.
template <class R>
void check_typed_round_trip(const dns::record& r)
{
    auto v = r.as<R>();
    if (v.has_error()) {
        FUZZ_CHECK(v.error() == dns::error::malformed_reply);
        return;
    }
    dns::encoder e;
    FUZZ_CHECK(!e.question("fuzz.example", R::type));
    FUZZ_CHECK(!e.answer(r.name(), r.ttl(), *v));
    auto bytes = e.finish();
    FUZZ_CHECK(bytes.has_value());
    auto m = dns::message_view::parse(*bytes);
    FUZZ_CHECK(m.has_value());
    FUZZ_CHECK(m->answers().size() == 1);
    const dns::record back = *m->answers().begin();
    FUZZ_CHECK(dns::name_equal(back.name(), r.name()));
    FUZZ_CHECK(back.ttl() == r.ttl());
    auto v2 = back.as<R>();
    FUZZ_CHECK(v2.has_value());
    FUZZ_CHECK(same(*v, *v2));
}

void check_record(const dns::record& r)
{
    check_name_round_trip(r.name());
    (void)dns::to_string(r.type());
    (void)dns::to_string(r.class_());
    FUZZ_CHECK(r.rdata_offset() + r.rdata().size() <= r.message().size());

    switch (r.type()) {
    case dns::rr_type::a:
        check_typed_round_trip<dns::a>(r);
        break;
    case dns::rr_type::aaaa:
        check_typed_round_trip<dns::aaaa>(r);
        break;
    case dns::rr_type::cname:
        check_typed_round_trip<dns::cname>(r);
        break;
    case dns::rr_type::ns:
        check_typed_round_trip<dns::ns>(r);
        break;
    case dns::rr_type::ptr:
        check_typed_round_trip<dns::ptr>(r);
        break;
    case dns::rr_type::mx:
        check_typed_round_trip<dns::mx>(r);
        break;
    case dns::rr_type::txt:
        check_typed_round_trip<dns::txt>(r);
        break;
    case dns::rr_type::srv:
        check_typed_round_trip<dns::srv>(r);
        break;
    case dns::rr_type::soa:
        check_typed_round_trip<dns::soa>(r);
        break;
    case dns::rr_type::caa:
        check_typed_round_trip<dns::caa>(r);
        break;
    case dns::rr_type::opt: {
        auto o = r.as<dns::opt>();
        if (o.has_value()) {
            dns::encoder e;
            FUZZ_CHECK(!e.opt(*o));
            auto bytes = e.finish();
            FUZZ_CHECK(bytes.has_value());
            auto m = dns::message_view::parse(*bytes);
            FUZZ_CHECK(m.has_value() && m->opt().has_value());
            auto o2 = m->opt()->as<dns::opt>();
            FUZZ_CHECK(o2.has_value());
            FUZZ_CHECK(o2->udp_payload == o->udp_payload);
            FUZZ_CHECK(o2->extended_rcode == o->extended_rcode);
            FUZZ_CHECK(o2->version == o->version);
            FUZZ_CHECK(o2->dnssec_ok == o->dnssec_ok);
            FUZZ_CHECK(o2->options.size() == o->options.size());
        }
        break;
    }
    default:
        // Decoding as a type the record is not must be refused, never crash.
        FUZZ_CHECK(r.as<dns::a>().error() == dns::error::invalid_record);
        break;
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const boost::span<const unsigned char> input(data, size);

    auto h = dns::decode_header(input);
    FUZZ_CHECK(h.has_value() == (size >= dns::header_size));

    auto m = dns::message_view::parse(input);
    if (m.has_error()) {
        FUZZ_CHECK(m.error() == dns::error::malformed_reply);
        return 0;
    }
    FUZZ_CHECK(m->size() <= size);
    const dns::header header = m->header();
    FUZZ_CHECK(header.id == h->id);
    (void)m->response_code();
    (void)dns::to_string(m->response_code());

    std::size_t n = 0;
    for (dns::question_view q : m->questions()) {
        check_name_round_trip(q.name());
        (void)q.to_question();
        ++n;
    }
    FUZZ_CHECK(n == header.question_count);

    for (dns::section s :
         {dns::section::answer, dns::section::authority, dns::section::additional}) {
        n = 0;
        for (dns::record r : m->records(s)) {
            check_record(r);
            ++n;
        }
        FUZZ_CHECK(n == m->records(s).size());
    }

    auto o = m->opt();
    if (o.has_value()) {
        FUZZ_CHECK(o->type() == dns::rr_type::opt);
        FUZZ_CHECK(o->name() == ".");
    }
    return 0;
}
