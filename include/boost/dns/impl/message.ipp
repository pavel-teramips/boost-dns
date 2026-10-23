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

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_IMPL_MESSAGE_IPP
