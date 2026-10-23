//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_IMPL_MESSAGE_IPP
#define BOOST_DNS_IMPL_MESSAGE_IPP

#include <boost/dns/detail/wire.hpp>
#include <boost/dns/message.hpp>
#include <boost/dns/name.hpp>

#include <boost/assert.hpp>

namespace boost {
namespace dns {
namespace detail {

void write_header(unsigned char* p, const header& h) noexcept
{
    std::uint16_t flags = 0;
    if (h.response) {
        flags |= 0x8000;
    }
    flags = static_cast<std::uint16_t>(flags | ((static_cast<unsigned>(h.op) & 0x0F) << 11));
    if (h.authoritative) {
        flags |= 0x0400;
    }
    if (h.truncated) {
        flags |= 0x0200;
    }
    if (h.recursion_desired) {
        flags |= 0x0100;
    }
    if (h.recursion_available) {
        flags |= 0x0080;
    }
    if (h.authentic_data) {
        flags |= 0x0020;
    }
    if (h.checking_disabled) {
        flags |= 0x0010;
    }
    flags = static_cast<std::uint16_t>(flags | (static_cast<unsigned>(h.response_code) & 0x0F));

    write_u16(p, h.id);
    write_u16(p + 2, flags);
    write_u16(p + 4, h.question_count);
    write_u16(p + 6, h.answer_count);
    write_u16(p + 8, h.authority_count);
    write_u16(p + 10, h.additional_count);
}

header read_header(const unsigned char* p) noexcept
{
    header h;
    h.id = read_u16(p);
    const std::uint16_t flags = read_u16(p + 2);
    h.response = (flags & 0x8000) != 0;
    h.op = static_cast<opcode>((flags >> 11) & 0x0F);
    h.authoritative = (flags & 0x0400) != 0;
    h.truncated = (flags & 0x0200) != 0;
    h.recursion_desired = (flags & 0x0100) != 0;
    h.recursion_available = (flags & 0x0080) != 0;
    h.authentic_data = (flags & 0x0020) != 0;
    h.checking_disabled = (flags & 0x0010) != 0;
    h.response_code = static_cast<rcode>(flags & 0x0F);
    h.question_count = read_u16(p + 4);
    h.answer_count = read_u16(p + 6);
    h.authority_count = read_u16(p + 8);
    h.additional_count = read_u16(p + 10);
    return h;
}

} // namespace detail

boost::system::result<header> decode_header(boost::span<const unsigned char> message) noexcept
{
    if (message.size() < header_size) {
        return error::malformed_reply;
    }
    return detail::read_header(message.data());
}

void encode_header(const header& h, std::vector<unsigned char>& out)
{
    const std::size_t mark = out.size();
    out.resize(mark + header_size);
    detail::write_header(out.data() + mark, h);
}

// question_view

std::string question_view::name() const
{
    std::string out;
    // Validated by message_view::parse; cannot fail here.
    (void)decode_name(boost::span<const unsigned char>(data_, size_), offset_, out);
    return out;
}

dns::question question_view::to_question() const
{
    dns::question q;
    q.name = name();
    q.type = type_;
    q.class_ = class_v_;
    return q;
}

// record

std::string record::name() const
{
    std::string out;
    (void)decode_name(boost::span<const unsigned char>(data_, size_), offset_, out);
    return out;
}

// iterators

question_view question_iterator::operator*() const noexcept
{
    question_view q;
    q.data_ = data_;
    q.size_ = size_;
    q.offset_ = offset_;
    const std::size_t after = *skip_name(boost::span<const unsigned char>(data_, size_), offset_);
    q.type_ = static_cast<rr_type>(detail::read_u16(data_ + after));
    q.class_v_ = static_cast<rr_class>(detail::read_u16(data_ + after + 2));
    return q;
}

question_iterator& question_iterator::operator++() noexcept
{
    offset_ = *skip_name(boost::span<const unsigned char>(data_, size_), offset_) + 4;
    return *this;
}

record record_iterator::operator*() const noexcept
{
    record r;
    r.data_ = data_;
    r.size_ = size_;
    r.offset_ = offset_;
    const std::size_t after = *skip_name(boost::span<const unsigned char>(data_, size_), offset_);
    r.type_ = static_cast<rr_type>(detail::read_u16(data_ + after));
    r.class_v_ = static_cast<rr_class>(detail::read_u16(data_ + after + 2));
    r.ttl_ = detail::read_u32(data_ + after + 4);
    r.rdlength_ = detail::read_u16(data_ + after + 8);
    r.rdata_offset_ = after + 10;
    return r;
}

record_iterator& record_iterator::operator++() noexcept
{
    const std::size_t after = *skip_name(boost::span<const unsigned char>(data_, size_), offset_);
    offset_ = after + 10 + detail::read_u16(data_ + after + 8);
    return *this;
}

// message_view

boost::system::result<message_view>
message_view::parse(boost::span<const unsigned char> message) noexcept
{
    if (message.size() < header_size) {
        return error::malformed_reply;
    }
    // Names are validated against the whole datagram, and every accessor
    // decodes against the same span: a pointer may legitimately land on a
    // label that extends past the last record.
    message_view v;
    v.data_ = message.data();
    v.size_ = message.size();

    const dns::header h = detail::read_header(message.data());
    v.count_[0] = h.question_count;
    v.count_[1] = h.answer_count;
    v.count_[2] = h.authority_count;
    v.count_[3] = h.additional_count;

    std::size_t pos = header_size;
    v.section_begin_[0] = pos;
    for (std::size_t i = 0; i < v.count_[0]; ++i) {
        auto after = skip_name(message, pos);
        if (after.has_error() || *after + 4 > message.size()) {
            return error::malformed_reply;
        }
        pos = *after + 4;
    }

    for (std::size_t s = 1; s <= 3; ++s) {
        v.section_begin_[s] = pos;
        for (std::size_t i = 0; i < v.count_[s]; ++i) {
            const std::size_t owner = pos;
            auto after = skip_name(message, pos);
            if (after.has_error() || *after + 10 > message.size()) {
                return error::malformed_reply;
            }
            const rr_type type = static_cast<rr_type>(detail::read_u16(message.data() + *after));
            const std::size_t rdlength = detail::read_u16(message.data() + *after + 8);
            if (*after + 10 + rdlength > message.size()) {
                return error::malformed_reply;
            }
            if (type == rr_type::opt) {
                // RFC 6891 section 6.1.1: at most one, owner must be the root, and
                // it belongs in the additional section.
                if (v.has_opt_ || s != 3 || message[owner] != 0) {
                    return error::malformed_reply;
                }
                v.has_opt_ = true;
                v.opt_offset_ = owner;
            }
            pos = *after + 10 + rdlength;
        }
    }
    v.section_begin_[4] = pos;
    return v;
}

rcode message_view::response_code() const noexcept
{
    const unsigned base = static_cast<unsigned>(detail::read_header(data_).response_code);
    if (!has_opt_) {
        return static_cast<rcode>(base);
    }
    const std::size_t after =
        *skip_name(boost::span<const unsigned char>(data_, size_), opt_offset_);
    const unsigned extended = detail::read_u32(data_ + after + 4) >> 24;
    return static_cast<rcode>((extended << 4) | base);
}

record_range message_view::records(section s) const noexcept
{
    BOOST_ASSERT(s != section::question);
    const std::size_t i = static_cast<std::size_t>(s);
    return record_range(data_, size_, section_begin_[i], section_begin_[i + 1], count_[i]);
}

std::optional<record> message_view::opt() const noexcept
{
    if (!has_opt_) {
        return std::nullopt;
    }
    return *record_iterator(data_, size_, opt_offset_);
}

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_IMPL_MESSAGE_IPP
