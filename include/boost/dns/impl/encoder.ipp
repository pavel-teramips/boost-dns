//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_IMPL_ENCODER_IPP
#define BOOST_DNS_IMPL_ENCODER_IPP

#include <boost/dns/detail/name.hpp>
#include <boost/dns/detail/wire.hpp>
#include <boost/dns/encoder.hpp>
#include <boost/dns/name.hpp>

#include <boost/assert.hpp>

namespace boost {
namespace dns {

encoder::encoder() : encoder(header()) {}

encoder::encoder(const header& h)
{
    header zeroed = h;
    zeroed.question_count = 0;
    zeroed.answer_count = 0;
    zeroed.authority_count = 0;
    zeroed.additional_count = 0;
    encode_header(zeroed, buffer_);
}

void encoder::set_header(const header& h) noexcept
{
    header kept = h;
    const header now = detail::read_header(buffer_.data());
    kept.question_count = now.question_count;
    kept.answer_count = now.answer_count;
    kept.authority_count = now.authority_count;
    kept.additional_count = now.additional_count;
    detail::write_header(buffer_.data(), kept);
}

void encoder::set_truncated(bool truncated) noexcept
{
    if (truncated) {
        buffer_[2] |= 0x02;
    } else {
        buffer_[2] = static_cast<unsigned char>(buffer_[2] & ~0x02);
    }
}

header encoder::current_header() const noexcept
{
    return detail::read_header(buffer_.data());
}

boost::system::error_code encoder::fail(boost::system::error_code ec) noexcept
{
    if (!error_) {
        error_ = ec;
    }
    return ec;
}

boost::system::error_code encoder::reserve(std::size_t n)
{
    if (buffer_.size() + n > max_message_size) {
        return fail(error::message_too_large);
    }
    return {};
}

void encoder::bump_count(section s) noexcept
{
    unsigned char* p = buffer_.data() + 4 + 2 * static_cast<std::size_t>(s);
    detail::write_u16(p, static_cast<std::uint16_t>(detail::read_u16(p) + 1));
}

boost::system::error_code encoder::write_name(std::string_view name, bool compress)
{
    // Split into labels; the presentation parser validates as it goes.
    std::vector<std::string> labels;
    const boost::system::error_code ec = detail::parse_presentation_name(
        name, [&labels](const unsigned char* bytes, std::size_t len) {
            labels.emplace_back(reinterpret_cast<const char*>(bytes), len);
        });
    if (ec) {
        return fail(ec);
    }

    // Keys for the suffix table: lowercased wire form of each suffix.
    auto suffix_key = [&labels](std::size_t from) {
        std::string key;
        for (std::size_t i = from; i < labels.size(); ++i) {
            key.push_back(static_cast<char>(labels[i].size()));
            for (char c : labels[i]) {
                key.push_back(
                    static_cast<char>(detail::ascii_lower(static_cast<unsigned char>(c))));
            }
        }
        return key;
    };

    std::size_t written = 0;
    for (; written < labels.size(); ++written) {
        if (compress) {
            auto it = suffixes_.find(suffix_key(written));
            if (it != suffixes_.end()) {
                // Labels before this one are written literally, then a pointer.
                if (const boost::system::error_code e = reserve(2)) {
                    return e;
                }
                detail::append_u16(buffer_, static_cast<std::uint16_t>(0xC000 | it->second));
                return {};
            }
        }
        const std::size_t offset = buffer_.size();
        if (const boost::system::error_code e = reserve(1 + labels[written].size())) {
            return e;
        }
        if (compress && offset <= detail::max_pointer_target) {
            suffixes_.emplace(suffix_key(written), static_cast<std::uint16_t>(offset));
        }
        detail::append_wire_label(buffer_,
                                  reinterpret_cast<const unsigned char*>(labels[written].data()),
                                  labels[written].size());
    }
    if (const boost::system::error_code e = reserve(1)) {
        return e;
    }
    buffer_.push_back(0);
    return {};
}

boost::system::error_code encoder::question(std::string_view name, rr_type type, rr_class class_)
{
    if (error_) {
        return error_;
    }
    BOOST_ASSERT(section_ == section::question && "questions must precede records");
    if (const boost::system::error_code ec = write_name(name, true)) {
        return ec;
    }
    if (const boost::system::error_code ec = reserve(4)) {
        return ec;
    }
    detail::append_u16(buffer_, static_cast<std::uint16_t>(type));
    detail::append_u16(buffer_, static_cast<std::uint16_t>(class_));
    bump_count(section::question);
    return {};
}

boost::system::error_code encoder::question(const dns::question& q)
{
    return question(q.name, q.type, q.class_);
}

boost::system::error_code encoder::begin_record(section s, std::string_view name, rr_type type,
                                                rr_class class_, std::uint32_t ttl,
                                                std::size_t& rdlength_offset)
{
    BOOST_ASSERT(s != section::question && "records belong to answer, authority or additional");
    BOOST_ASSERT(s >= section_ && "sections must be appended in order");
    section_ = s;
    if (const boost::system::error_code ec = write_name(name, true)) {
        return ec;
    }
    if (const boost::system::error_code ec = reserve(10)) {
        return ec;
    }
    detail::append_u16(buffer_, static_cast<std::uint16_t>(type));
    detail::append_u16(buffer_, static_cast<std::uint16_t>(class_));
    detail::append_u32(buffer_, ttl);
    rdlength_offset = buffer_.size();
    detail::append_u16(buffer_, 0);
    return {};
}

boost::system::error_code encoder::end_record(std::size_t rdlength_offset)
{
    const std::size_t rdlength = buffer_.size() - rdlength_offset - 2;
    if (rdlength > 0xFFFF) {
        return fail(error::message_too_large);
    }
    detail::write_u16(buffer_.data() + rdlength_offset, static_cast<std::uint16_t>(rdlength));
    bump_count(section_);
    return {};
}

boost::system::error_code encoder::record(section s, std::string_view name, rr_type type,
                                          rr_class class_, std::uint32_t ttl,
                                          boost::span<const unsigned char> rdata)
{
    if (error_) {
        return error_;
    }
    std::size_t rdlength_offset = 0;
    if (const boost::system::error_code ec =
            begin_record(s, name, type, class_, ttl, rdlength_offset)) {
        return ec;
    }
    if (rdata.size() > 0xFFFF) {
        return fail(error::message_too_large);
    }
    if (const boost::system::error_code ec = reserve(rdata.size())) {
        return ec;
    }
    buffer_.insert(buffer_.end(), rdata.begin(), rdata.end());
    return end_record(rdlength_offset);
}

boost::system::error_code encoder::answer(std::string_view name, rr_type type, rr_class class_,
                                          std::uint32_t ttl, boost::span<const unsigned char> rdata)
{
    return record(section::answer, name, type, class_, ttl, rdata);
}

boost::system::error_code encoder::authority(std::string_view name, rr_type type, rr_class class_,
                                             std::uint32_t ttl,
                                             boost::span<const unsigned char> rdata)
{
    return record(section::authority, name, type, class_, ttl, rdata);
}

boost::system::error_code encoder::additional(std::string_view name, rr_type type, rr_class class_,
                                              std::uint32_t ttl,
                                              boost::span<const unsigned char> rdata)
{
    return record(section::additional, name, type, class_, ttl, rdata);
}

boost::system::error_code encoder::opt(std::uint16_t udp_payload, bool dnssec_ok,
                                       std::uint8_t extended_rcode, std::uint8_t version)
{
    const std::uint32_t ttl = (static_cast<std::uint32_t>(extended_rcode) << 24) |
                              (static_cast<std::uint32_t>(version) << 16) |
                              (dnssec_ok ? 0x8000u : 0u);
    return record(section::additional, ".", rr_type::opt, static_cast<rr_class>(udp_payload), ttl,
                  {});
}

boost::system::result<std::vector<unsigned char>> encoder::finish()
{
    const boost::system::error_code ec = error_;
    std::vector<unsigned char> out = std::move(buffer_);
    buffer_.clear();
    encode_header(header(), buffer_);
    suffixes_.clear();
    error_ = {};
    section_ = section::question;
    if (ec) {
        return ec;
    }
    return out;
}

// rdata_writer

boost::system::error_code rdata_writer::write_name(std::string_view name, bool compress)
{
    return encoder_.write_name(name, compress);
}

boost::system::error_code rdata_writer::write_u8(std::uint8_t v)
{
    if (const boost::system::error_code ec = encoder_.reserve(1)) {
        return ec;
    }
    detail::append_u8(encoder_.buffer_, v);
    return {};
}

boost::system::error_code rdata_writer::write_u16(std::uint16_t v)
{
    if (const boost::system::error_code ec = encoder_.reserve(2)) {
        return ec;
    }
    detail::append_u16(encoder_.buffer_, v);
    return {};
}

boost::system::error_code rdata_writer::write_u32(std::uint32_t v)
{
    if (const boost::system::error_code ec = encoder_.reserve(4)) {
        return ec;
    }
    detail::append_u32(encoder_.buffer_, v);
    return {};
}

boost::system::error_code rdata_writer::write_bytes(boost::span<const unsigned char> bytes)
{
    if (const boost::system::error_code ec = encoder_.reserve(bytes.size())) {
        return ec;
    }
    encoder_.buffer_.insert(encoder_.buffer_.end(), bytes.begin(), bytes.end());
    return {};
}

boost::system::error_code rdata_writer::write_character_string(std::string_view s)
{
    if (s.size() > 255) {
        return encoder_.fail(error::message_too_large);
    }
    if (const boost::system::error_code ec = encoder_.reserve(1 + s.size())) {
        return ec;
    }
    detail::append_u8(encoder_.buffer_, static_cast<std::uint8_t>(s.size()));
    encoder_.buffer_.insert(encoder_.buffer_.end(), s.begin(), s.end());
    return {};
}

// encode_query

boost::system::result<std::vector<unsigned char>> encode_query(std::uint16_t id, const question& q,
                                                               const query_options& options)
{
    header h;
    h.id = id;
    h.op = opcode::query;
    h.recursion_desired = options.recursion_desired;
    h.checking_disabled = options.checking_disabled;
    encoder e(h);
    e.question(q);
    if (options.edns0) {
        e.opt(options.udp_payload, options.dnssec_ok);
    }
    return e.finish();
}

boost::system::result<std::vector<unsigned char>>
encode_query(std::uint16_t id, std::string_view name, rr_type type, const query_options& options)
{
    question q;
    q.name = std::string(name);
    q.type = type;
    q.class_ = rr_class::in;
    return encode_query(id, q, options);
}

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_IMPL_ENCODER_IPP
