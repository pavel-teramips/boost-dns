//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_ENCODER_HPP
#define BOOST_DNS_ENCODER_HPP

#include <boost/dns/detail/config.hpp>
#include <boost/dns/error.hpp>
#include <boost/dns/message.hpp>
#include <boost/dns/types.hpp>

#include <boost/core/span.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace boost {
namespace dns {

class encoder;
struct opt;

/** Writes the RDATA of one record while an @ref encoder builds it.

    A typed record `R` is encoded by `R::encode(const R&, rdata_writer&)`,
    which calls these primitives. The writer is only valid during that call.
*/
class rdata_writer {
public:
    /** Writes a name in wire form.

        @param name Presentation-form name.
        @param compress Whether the name may be compressed against names
        already in the message and used as a target for later pointers. RFC
        3597 permits compression only in the RDATA of the RFC 1035 types.
    */
    BOOST_DNS_DECL boost::system::error_code write_name(std::string_view name, bool compress);

    /// Writes one byte.
    BOOST_DNS_DECL boost::system::error_code write_u8(std::uint8_t v);

    /// Writes a 16-bit integer in network order.
    BOOST_DNS_DECL boost::system::error_code write_u16(std::uint16_t v);

    /// Writes a 32-bit integer in network order.
    BOOST_DNS_DECL boost::system::error_code write_u32(std::uint32_t v);

    /// Writes raw bytes.
    BOOST_DNS_DECL boost::system::error_code write_bytes(boost::span<const unsigned char> bytes);

    /// Writes a character-string: one length byte and up to 255 bytes (RFC 1035 section 3.3).
    BOOST_DNS_DECL boost::system::error_code write_character_string(std::string_view s);

private:
    friend class encoder;
    explicit rdata_writer(encoder& e) noexcept : encoder_(e) {}
    encoder& encoder_;
};

/** Builds a DNS message in wire form, with name compression.

    Sections are appended in order: questions, then answers, authority and
    additional records. The header counts are maintained as entries are
    added. The first failure is remembered; later appends are ignored and
    @ref finish reports it, so an incomplete message is never handed out.

    @par Example
    @code
    encoder e(h);
    e.question("example.com", rr_type::a);
    e.answer("example.com", 300, dns::a{address});
    auto bytes = e.finish();  // result<std::vector<unsigned char>>
    @endcode
*/
class encoder {
public:
    /// Starts a message with a zeroed header.
    BOOST_DNS_DECL encoder();

    /// Starts a message with the given header; its section counts are recomputed.
    BOOST_DNS_DECL explicit encoder(const header& h);

    /// Rewrites the identifier and flags, keeping the section counts.
    BOOST_DNS_DECL void set_header(const header& h) noexcept;

    /// Sets or clears the TC bit of the header in place.
    BOOST_DNS_DECL void set_truncated(bool truncated) noexcept;

    /// Appends a question.
    BOOST_DNS_DECL boost::system::error_code question(std::string_view name, rr_type type,
                                                      rr_class class_ = rr_class::in);

    /// Appends a question.
    BOOST_DNS_DECL boost::system::error_code question(const dns::question& q);

    /// Appends a record with raw RDATA to the answer section.
    BOOST_DNS_DECL boost::system::error_code answer(std::string_view name, rr_type type,
                                                    rr_class class_, std::uint32_t ttl,
                                                    boost::span<const unsigned char> rdata);

    /// Appends a record with raw RDATA to the authority section.
    BOOST_DNS_DECL boost::system::error_code authority(std::string_view name, rr_type type,
                                                       rr_class class_, std::uint32_t ttl,
                                                       boost::span<const unsigned char> rdata);

    /// Appends a record with raw RDATA to the additional section.
    BOOST_DNS_DECL boost::system::error_code additional(std::string_view name, rr_type type,
                                                        rr_class class_, std::uint32_t ttl,
                                                        boost::span<const unsigned char> rdata);

    /// Appends a record with raw RDATA to section `s`.
    BOOST_DNS_DECL boost::system::error_code record(section s, std::string_view name, rr_type type,
                                                    rr_class class_, std::uint32_t ttl,
                                                    boost::span<const unsigned char> rdata);

    /// Appends a typed class-IN record to the answer section.
    template <class R>
    boost::system::error_code answer(std::string_view name, std::uint32_t ttl, const R& rdata)
    {
        return record(section::answer, name, ttl, rdata);
    }

    /// Appends a typed class-IN record to the authority section.
    template <class R>
    boost::system::error_code authority(std::string_view name, std::uint32_t ttl, const R& rdata)
    {
        return record(section::authority, name, ttl, rdata);
    }

    /// Appends a typed class-IN record to the additional section.
    template <class R>
    boost::system::error_code additional(std::string_view name, std::uint32_t ttl, const R& rdata)
    {
        return record(section::additional, name, ttl, rdata);
    }

    /** Appends a typed class-IN record to section `s`.

        `R` provides `static constexpr rr_type type` and
        `static error_code encode(const R&, rdata_writer&)`.
    */
    template <class R>
    boost::system::error_code record(section s, std::string_view name, std::uint32_t ttl,
                                     const R& rdata)
    {
        if (error_) {
            return error_;
        }
        std::size_t rdlength_offset = 0;
        boost::system::error_code ec =
            begin_record(s, name, R::type, rr_class::in, ttl, rdlength_offset);
        if (ec) {
            return ec;
        }
        rdata_writer w(*this);
        ec = R::encode(rdata, w);
        if (ec) {
            return fail(ec);
        }
        return end_record(rdlength_offset);
    }

    /** Appends an OPT pseudo-record (RFC 6891) to the additional section with
        empty RDATA: owner is the root, the class carries the requester's UDP
        payload size, the TTL carries the extended rcode, version and flags.
    */
    BOOST_DNS_DECL boost::system::error_code opt(std::uint16_t udp_payload, bool dnssec_ok = false,
                                                 std::uint8_t extended_rcode = 0,
                                                 std::uint8_t version = 0);

    /// Appends an OPT pseudo-record with the given fields and options (declared in rdata.hpp).
    BOOST_DNS_DECL boost::system::error_code opt(const dns::opt& o);

    /// The first error, if any append failed.
    boost::system::error_code error() const noexcept { return error_; }

    /// The bytes written so far; meaningful only while @ref error is empty.
    const std::vector<unsigned char>& data() const noexcept { return buffer_; }

    /// The size of the message so far.
    std::size_t size() const noexcept { return buffer_.size(); }

    /// The header as it currently stands, counts included.
    BOOST_DNS_DECL dns::header current_header() const noexcept;

    /** Returns the finished message, or the first error. Either way the
        encoder is left as a default-constructed one: a zeroed header and an
        empty compression table.
    */
    BOOST_DNS_DECL boost::system::result<std::vector<unsigned char>> finish();

private:
    friend class rdata_writer;

    BOOST_DNS_DECL boost::system::error_code fail(boost::system::error_code ec) noexcept;
    BOOST_DNS_DECL boost::system::error_code begin_record(section s, std::string_view name,
                                                          rr_type type, rr_class class_,
                                                          std::uint32_t ttl,
                                                          std::size_t& rdlength_offset);
    BOOST_DNS_DECL boost::system::error_code end_record(std::size_t rdlength_offset);
    BOOST_DNS_DECL boost::system::error_code write_name(std::string_view name, bool compress);
    BOOST_DNS_DECL boost::system::error_code reserve(std::size_t n);
    BOOST_DNS_DECL void bump_count(section s) noexcept;

    std::vector<unsigned char> buffer_;
    std::unordered_map<std::string, std::uint16_t> suffixes_;
    boost::system::error_code error_;
    section section_ = section::question;
};

/// Options for @ref encode_query.
struct query_options {
    /// Set the RD bit, asking a recursive server to resolve on our behalf.
    bool recursion_desired = true;

    /// Set the CD bit, asking the server not to validate DNSSEC.
    bool checking_disabled = false;

    /// Add an OPT pseudo-record advertising `udp_payload` (RFC 6891).
    bool edns0 = true;

    /// The UDP payload size advertised when `edns0` is set.
    std::uint16_t udp_payload = 1232;

    /// Set the DO bit of the OPT record, asking for DNSSEC records.
    bool dnssec_ok = false;
};

/// Encodes a standard query with one question.
BOOST_DNS_DECL boost::system::result<std::vector<unsigned char>>
encode_query(std::uint16_t id, const question& q, const query_options& options = {});

/// Encodes a standard query with one class-IN question.
BOOST_DNS_DECL boost::system::result<std::vector<unsigned char>>
encode_query(std::uint16_t id, std::string_view name, rr_type type,
             const query_options& options = {});

} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/impl/encoder.ipp>
#endif

#endif // BOOST_DNS_ENCODER_HPP
