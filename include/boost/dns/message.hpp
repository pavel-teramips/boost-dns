//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_MESSAGE_HPP
#define BOOST_DNS_MESSAGE_HPP

#include <boost/dns/detail/config.hpp>
#include <boost/dns/error.hpp>
#include <boost/dns/types.hpp>

#include <boost/core/span.hpp>
#include <boost/system/result.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace boost {
namespace dns {

/// The four sections of a message (RFC 1035 section 4.1).
enum class section { question, answer, authority, additional };

/** The message header (RFC 1035 section 4.1.1), decoded.

    `response_code` holds the four bits carried in the header; a reply with an
    OPT pseudo-record may extend it (RFC 6891 section 6.1.3), which
    `message_view::response_code()` accounts for.
*/
struct header {
    /// The identifier chosen by the requester and copied into the reply.
    std::uint16_t id = 0;

    /// QR: set in a response, clear in a query.
    bool response = false;

    /// The kind of query.
    opcode op = opcode::query;

    /// AA: the responding server is authoritative for the question's zone.
    bool authoritative = false;

    /// TC: the message was cut to fit the transport; what follows is incomplete.
    bool truncated = false;

    /// RD: the requester asks the server to resolve recursively.
    bool recursion_desired = false;

    /// RA: the server offers recursion.
    bool recursion_available = false;

    /// AD: the server validated the answer (RFC 4035). Not trusted by this library.
    bool authentic_data = false;

    /// CD: the requester asks the server not to validate.
    bool checking_disabled = false;

    /// The four-bit response code.
    rcode response_code = rcode::noerror;

    /// Number of entries in the question section.
    std::uint16_t question_count = 0;

    /// Number of records in the answer section.
    std::uint16_t answer_count = 0;

    /// Number of records in the authority section.
    std::uint16_t authority_count = 0;

    /// Number of records in the additional section.
    std::uint16_t additional_count = 0;
};

/// An entry of the question section (RFC 1035 section 4.1.2).
struct question {
    /// The name asked about, in presentation form.
    std::string name;

    /// The record type asked for.
    rr_type type = rr_type::a;

    /// The class asked for.
    rr_class class_ = rr_class::in;
};

/** Decodes the header at the start of `message`.

    Only the first 12 bytes are read, so the identifier and the TC bit of a
    reply can be inspected even when the rest of it does not parse.

    @return The header, or `error::malformed_reply` when `message` is shorter than 12 bytes.
*/
BOOST_DNS_DECL boost::system::result<header>
decode_header(boost::span<const unsigned char> message) noexcept;

/// Appends the 12-byte wire form of `h` to `out`.
BOOST_DNS_DECL void encode_header(const header& h, std::vector<unsigned char>& out);

namespace detail {

BOOST_DNS_DECL void write_header(unsigned char* p, const header& h) noexcept;
BOOST_DNS_DECL header read_header(const unsigned char* p) noexcept;

} // namespace detail

} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/impl/message.ipp>
#endif

#endif // BOOST_DNS_MESSAGE_HPP
