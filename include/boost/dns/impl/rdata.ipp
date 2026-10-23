//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_IMPL_RDATA_IPP
#define BOOST_DNS_IMPL_RDATA_IPP

#include <boost/dns/detail/wire.hpp>
#include <boost/dns/name.hpp>
#include <boost/dns/rdata.hpp>

namespace boost {
namespace dns {
namespace detail {

// Reads the name at `pos`, which must lie within and end within the RDATA of `r`.
inline boost::system::result<std::size_t> rdata_name(const record& r, std::size_t pos,
                                                     std::string& out)
{
    const std::size_t end = r.rdata_offset() + r.rdata().size();
    if (pos >= end) {
        return error::malformed_reply;
    }
    auto after = decode_name(r.message(), pos, out);
    if (after.has_error()) {
        return after.error();
    }
    if (*after > end) {
        return error::malformed_reply; // the name runs past RDATA
    }
    return after;
}

inline boost::system::error_code check_type(const record& r, rr_type expected) noexcept
{
    return r.type() == expected ? boost::system::error_code() : error::invalid_record;
}

} // namespace detail

// a

boost::system::result<a> a::decode(const record& r)
{
    if (const boost::system::error_code ec = detail::check_type(r, type)) {
        return ec;
    }
    const boost::span<const unsigned char> d = r.rdata();
    if (d.size() != 4) {
        return error::malformed_reply;
    }
    boost::asio::ip::address_v4::bytes_type bytes;
    for (std::size_t i = 0; i < 4; ++i) {
        bytes[i] = d[i];
    }
    a out;
    out.address = boost::asio::ip::address_v4(bytes);
    return out;
}

boost::system::error_code a::encode(const a& v, rdata_writer& w)
{
    const boost::asio::ip::address_v4::bytes_type bytes = v.address.to_bytes();
    return w.write_bytes(boost::span<const unsigned char>(bytes.data(), bytes.size()));
}

// aaaa

boost::system::result<aaaa> aaaa::decode(const record& r)
{
    if (const boost::system::error_code ec = detail::check_type(r, type)) {
        return ec;
    }
    const boost::span<const unsigned char> d = r.rdata();
    if (d.size() != 16) {
        return error::malformed_reply;
    }
    boost::asio::ip::address_v6::bytes_type bytes;
    for (std::size_t i = 0; i < 16; ++i) {
        bytes[i] = d[i];
    }
    aaaa out;
    out.address = boost::asio::ip::address_v6(bytes);
    return out;
}

boost::system::error_code aaaa::encode(const aaaa& v, rdata_writer& w)
{
    const boost::asio::ip::address_v6::bytes_type bytes = v.address.to_bytes();
    return w.write_bytes(boost::span<const unsigned char>(bytes.data(), bytes.size()));
}

// cname, ns, ptr: a single name filling RDATA exactly

namespace detail {

inline boost::system::result<std::string> single_name(const record& r, rr_type expected)
{
    if (const boost::system::error_code ec = check_type(r, expected)) {
        return ec;
    }
    std::string name;
    auto after = rdata_name(r, r.rdata_offset(), name);
    if (after.has_error()) {
        return after.error();
    }
    if (*after != r.rdata_offset() + r.rdata().size()) {
        return error::malformed_reply; // bytes after the name
    }
    return name;
}

} // namespace detail

boost::system::result<cname> cname::decode(const record& r)
{
    auto n = detail::single_name(r, type);
    if (n.has_error()) {
        return n.error();
    }
    cname out;
    out.name = std::move(*n);
    return out;
}

boost::system::error_code cname::encode(const cname& v, rdata_writer& w)
{
    return w.write_name(v.name, true);
}

boost::system::result<ns> ns::decode(const record& r)
{
    auto n = detail::single_name(r, type);
    if (n.has_error()) {
        return n.error();
    }
    ns out;
    out.name = std::move(*n);
    return out;
}

boost::system::error_code ns::encode(const ns& v, rdata_writer& w)
{
    return w.write_name(v.name, true);
}

boost::system::result<ptr> ptr::decode(const record& r)
{
    auto n = detail::single_name(r, type);
    if (n.has_error()) {
        return n.error();
    }
    ptr out;
    out.name = std::move(*n);
    return out;
}

boost::system::error_code ptr::encode(const ptr& v, rdata_writer& w)
{
    return w.write_name(v.name, true);
}

// mx

boost::system::result<mx> mx::decode(const record& r)
{
    if (const boost::system::error_code ec = detail::check_type(r, type)) {
        return ec;
    }
    const boost::span<const unsigned char> d = r.rdata();
    if (d.size() < 3) {
        return error::malformed_reply;
    }
    mx out;
    out.preference = detail::read_u16(d.data());
    auto after = detail::rdata_name(r, r.rdata_offset() + 2, out.exchange);
    if (after.has_error()) {
        return after.error();
    }
    if (*after != r.rdata_offset() + d.size()) {
        return error::malformed_reply;
    }
    return out;
}

boost::system::error_code mx::encode(const mx& v, rdata_writer& w)
{
    if (const boost::system::error_code ec = w.write_u16(v.preference)) {
        return ec;
    }
    return w.write_name(v.exchange, true);
}

// txt

boost::system::result<txt> txt::decode(const record& r)
{
    if (const boost::system::error_code ec = detail::check_type(r, type)) {
        return ec;
    }
    const boost::span<const unsigned char> d = r.rdata();
    if (d.empty()) {
        return error::malformed_reply; // one or more character-strings
    }
    txt out;
    std::size_t pos = 0;
    while (pos < d.size()) {
        const std::size_t len = d[pos];
        if (pos + 1 + len > d.size()) {
            return error::malformed_reply;
        }
        out.strings.emplace_back(reinterpret_cast<const char*>(d.data() + pos + 1), len);
        pos += 1 + len;
    }
    return out;
}

boost::system::error_code txt::encode(const txt& v, rdata_writer& w)
{
    if (v.strings.empty()) {
        return error::invalid_record;
    }
    for (const std::string& s : v.strings) {
        if (const boost::system::error_code ec = w.write_character_string(s)) {
            return ec;
        }
    }
    return {};
}

// srv

boost::system::result<srv> srv::decode(const record& r)
{
    if (const boost::system::error_code ec = detail::check_type(r, type)) {
        return ec;
    }
    const boost::span<const unsigned char> d = r.rdata();
    if (d.size() < 7) {
        return error::malformed_reply;
    }
    srv out;
    out.priority = detail::read_u16(d.data());
    out.weight = detail::read_u16(d.data() + 2);
    out.port = detail::read_u16(d.data() + 4);
    auto after = detail::rdata_name(r, r.rdata_offset() + 6, out.target);
    if (after.has_error()) {
        return after.error();
    }
    if (*after != r.rdata_offset() + d.size()) {
        return error::malformed_reply;
    }
    return out;
}

boost::system::error_code srv::encode(const srv& v, rdata_writer& w)
{
    if (const boost::system::error_code ec = w.write_u16(v.priority)) {
        return ec;
    }
    if (const boost::system::error_code ec = w.write_u16(v.weight)) {
        return ec;
    }
    if (const boost::system::error_code ec = w.write_u16(v.port)) {
        return ec;
    }
    return w.write_name(v.target, false); // RFC 2782: not compressed
}

// soa

boost::system::result<soa> soa::decode(const record& r)
{
    if (const boost::system::error_code ec = detail::check_type(r, type)) {
        return ec;
    }
    const boost::span<const unsigned char> d = r.rdata();
    const std::size_t end = r.rdata_offset() + d.size();
    soa out;
    auto after = detail::rdata_name(r, r.rdata_offset(), out.mname);
    if (after.has_error()) {
        return after.error();
    }
    after = detail::rdata_name(r, *after, out.rname);
    if (after.has_error()) {
        return after.error();
    }
    if (*after + 20 != end) {
        return error::malformed_reply;
    }
    const unsigned char* p = r.message().data() + *after;
    out.serial = detail::read_u32(p);
    out.refresh = detail::read_u32(p + 4);
    out.retry = detail::read_u32(p + 8);
    out.expire = detail::read_u32(p + 12);
    out.minimum = detail::read_u32(p + 16);
    return out;
}

boost::system::error_code soa::encode(const soa& v, rdata_writer& w)
{
    if (const boost::system::error_code ec = w.write_name(v.mname, true)) {
        return ec;
    }
    if (const boost::system::error_code ec = w.write_name(v.rname, true)) {
        return ec;
    }
    for (std::uint32_t x : {v.serial, v.refresh, v.retry, v.expire, v.minimum}) {
        if (const boost::system::error_code ec = w.write_u32(x)) {
            return ec;
        }
    }
    return {};
}

// caa

boost::system::result<caa> caa::decode(const record& r)
{
    if (const boost::system::error_code ec = detail::check_type(r, type)) {
        return ec;
    }
    const boost::span<const unsigned char> d = r.rdata();
    if (d.size() < 2) {
        return error::malformed_reply;
    }
    const std::size_t tag_len = d[1];
    if (tag_len == 0 || 2 + tag_len > d.size()) {
        return error::malformed_reply; // RFC 8659 section 4.1: tag length at least 1
    }
    caa out;
    out.flags = d[0];
    out.tag.assign(reinterpret_cast<const char*>(d.data() + 2), tag_len);
    out.value.assign(reinterpret_cast<const char*>(d.data() + 2 + tag_len), d.size() - 2 - tag_len);
    return out;
}

boost::system::error_code caa::encode(const caa& v, rdata_writer& w)
{
    if (v.tag.empty() || v.tag.size() > 255) {
        return error::invalid_record;
    }
    if (const boost::system::error_code ec = w.write_u8(v.flags)) {
        return ec;
    }
    if (const boost::system::error_code ec = w.write_u8(static_cast<std::uint8_t>(v.tag.size()))) {
        return ec;
    }
    if (const boost::system::error_code ec = w.write_bytes(boost::span<const unsigned char>(
            reinterpret_cast<const unsigned char*>(v.tag.data()), v.tag.size()))) {
        return ec;
    }
    return w.write_bytes(boost::span<const unsigned char>(
        reinterpret_cast<const unsigned char*>(v.value.data()), v.value.size()));
}

// opt

boost::system::result<opt> opt::decode(const record& r)
{
    if (const boost::system::error_code ec = detail::check_type(r, type)) {
        return ec;
    }
    opt out;
    out.udp_payload = static_cast<std::uint16_t>(r.class_());
    const std::uint32_t ttl = r.ttl();
    out.extended_rcode = static_cast<std::uint8_t>(ttl >> 24);
    out.version = static_cast<std::uint8_t>((ttl >> 16) & 0xFF);
    out.flags = static_cast<std::uint16_t>(ttl & 0xFFFF);
    out.dnssec_ok = (out.flags & 0x8000) != 0;
    const boost::span<const unsigned char> d = r.rdata();
    std::size_t pos = 0;
    while (pos < d.size()) {
        if (pos + 4 > d.size()) {
            return error::malformed_reply;
        }
        edns_option o;
        o.code = detail::read_u16(d.data() + pos);
        const std::size_t len = detail::read_u16(d.data() + pos + 2);
        if (pos + 4 + len > d.size()) {
            return error::malformed_reply;
        }
        o.data.assign(d.data() + pos + 4, d.data() + pos + 4 + len);
        out.options.push_back(std::move(o));
        pos += 4 + len;
    }
    return out;
}

boost::system::error_code encoder::opt(const dns::opt& o)
{
    if (error_) {
        return error_;
    }
    const std::uint32_t ttl =
        (static_cast<std::uint32_t>(o.extended_rcode) << 24) |
        (static_cast<std::uint32_t>(o.version) << 16) |
        static_cast<std::uint32_t>(o.dnssec_ok ? (o.flags | 0x8000u) : (o.flags & 0x7FFFu));
    std::size_t rdlength_offset = 0;
    if (const boost::system::error_code ec =
            begin_record(section::additional, ".", rr_type::opt,
                         static_cast<rr_class>(o.udp_payload), ttl, rdlength_offset)) {
        return ec;
    }
    rdata_writer w(*this);
    for (const edns_option& option : o.options) {
        if (option.data.size() > 0xFFFF) {
            return fail(error::invalid_record);
        }
        if (const boost::system::error_code ec = w.write_u16(option.code)) {
            return ec;
        }
        if (const boost::system::error_code ec =
                w.write_u16(static_cast<std::uint16_t>(option.data.size()))) {
            return ec;
        }
        if (const boost::system::error_code ec = w.write_bytes(option.data)) {
            return ec;
        }
    }
    return end_record(rdlength_offset);
}

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_IMPL_RDATA_IPP
