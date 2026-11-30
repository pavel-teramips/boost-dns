//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_DETAIL_ANSWER_HPP
#define BOOST_DNS_DETAIL_ANSWER_HPP

#include <boost/dns/detail/config.hpp>
#include <boost/dns/detail/wire.hpp>
#include <boost/dns/message.hpp>
#include <boost/dns/name.hpp>
#include <boost/dns/rdata.hpp>
#include <boost/dns/types.hpp>

#include <boost/core/span.hpp>

#include <cstdint>
#include <string>

namespace boost {
namespace dns {
namespace detail {

// The longest CNAME chain followed inside one answer (SPEC section 4, rule 6).
constexpr int max_cname_hops = 16;

// What a datagram or a TCP message is, to the query that sent `id` and `q`.
enum class reply_kind {
    ignore,       // not a reply to this query: another ID, another question, not a response
    malformed,    // the reply to this query, but it does not parse
    truncated,    // the reply to this query, cut short (TC)
    final_answer, // NOERROR or NXDOMAIN: the server's answer
    failure       // any other response code: this server will not answer
};

struct reply_check {
    reply_kind kind = reply_kind::ignore;
    rcode code = rcode::noerror;
};

inline bool is_error_only_rcode(rcode r) noexcept
{
    return r == rcode::servfail || r == rcode::notimp || r == rcode::refused;
}

// Matches a reply against the query it may answer (SPEC section 4, rule 5).
// Over TCP (`stream`) the TC bit means nothing (RFC 7766) and is not reported.
// A datagram the receiver `cut` short counts as truncated once its header and
// question match.
inline reply_check check_reply(boost::span<const unsigned char> data, std::uint16_t id,
                               const question& q, bool stream, bool cut = false)
{
    reply_check out;
    if (data.size() < header_size) {
        return out;
    }
    const header h = read_header(data.data());
    if (h.id != id || !h.response || h.op != opcode::query) {
        return out;
    }

    // Some recursive resolvers refuse with the bare header and no question;
    // glibc takes that as the server's error (res_send.c, send_dg).
    if (data.size() == header_size && h.question_count == 0 &&
        is_error_only_rcode(h.response_code)) {
        out.kind = reply_kind::failure;
        out.code = h.response_code;
        return out;
    }

    if (h.question_count != 1) {
        return out;
    }
    std::string asked;
    const auto after = decode_name(data, header_size, asked);
    if (after.has_error() || *after + 4 > data.size()) {
        return out;
    }
    const rr_type type = static_cast<rr_type>(read_u16(data.data() + *after));
    const rr_class class_ = static_cast<rr_class>(read_u16(data.data() + *after + 2));
    if (type != q.type || class_ != q.class_ || !name_equal(asked, q.name)) {
        return out;
    }

    if ((h.truncated || cut) && !stream) {
        out.kind = reply_kind::truncated;
        out.code = h.response_code;
        return out;
    }
    const auto view = message_view::parse(data);
    if (view.has_error()) {
        out.kind = reply_kind::malformed;
        return out;
    }
    out.code = view->response_code();
    out.kind = (out.code == rcode::noerror || out.code == rcode::nxdomain) ? reply_kind::final_answer
                                                                           : reply_kind::failure;
    return out;
}

// The owner name the data for `q` sits at: `q.name` followed through the
// CNAME records of the answer section, at most max_cname_hops hops. A CNAME
// of another class, or one whose target does not decode, does not move the
// chain. A query for CNAME or ANY is answered at the name itself.
inline std::string follow_cnames(const message_view& m, const question& q)
{
    std::string target = q.name;
    if (q.type == rr_type::cname || q.type == rr_type::any) {
        return target;
    }
    for (int hop = 0; hop < max_cname_hops; ++hop) {
        bool moved = false;
        for (const record r : m.answers()) {
            if (r.type() != rr_type::cname || r.class_() != q.class_ ||
                !name_equal(r.name(), target)) {
                continue;
            }
            const auto alias = r.as<cname>();
            if (alias.has_value()) {
                target = alias->name;
                moved = true;
            }
            break;
        }
        if (!moved) {
            break;
        }
    }
    return target;
}

// Whether the answer section holds data of the question's type and class
// at `owner`.
inline bool has_data(const message_view& m, const question& q, const std::string& owner)
{
    for (const record r : m.answers()) {
        if (r.class_() != q.class_ || (q.type != rr_type::any && r.type() != q.type)) {
            continue;
        }
        if (name_equal(r.name(), owner)) {
            return true;
        }
    }
    return false;
}

} // namespace detail
} // namespace dns
} // namespace boost

#endif // BOOST_DNS_DETAIL_ANSWER_HPP
