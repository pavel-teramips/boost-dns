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
#include <iterator>
#include <optional>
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

/** A view of one entry of the question section of a parsed message.

    Valid while the bytes of the message it was parsed from are.
*/
class question_view {
public:
    question_view() = default;

    /// The name asked about, decoded to presentation form.
    BOOST_DNS_DECL std::string name() const;

    /// The record type asked for.
    rr_type type() const noexcept { return type_; }

    /// The class asked for.
    rr_class class_() const noexcept { return class_v_; }

    /// Copies the entry into an owning @ref question.
    BOOST_DNS_DECL dns::question to_question() const;

    /// The offset of this entry in the message.
    std::size_t offset() const noexcept { return offset_; }

private:
    friend class question_iterator;
    const unsigned char* data_ = nullptr;
    std::size_t size_ = 0;
    std::size_t offset_ = 0;
    rr_type type_ = rr_type::a;
    rr_class class_v_ = rr_class::in;
};

/** A view of one resource record of a parsed message (RFC 1035 section 4.1.3).

    Valid while the bytes of the message it was parsed from are. The fixed
    fields are decoded; RDATA is exposed raw and through typed decoding.
*/
class record {
public:
    record() = default;

    /// The owner name, decoded to presentation form.
    BOOST_DNS_DECL std::string name() const;

    /// The record type.
    rr_type type() const noexcept { return type_; }

    /// The class. For an OPT pseudo-record this field carries the UDP payload size.
    rr_class class_() const noexcept { return class_v_; }

    /// The time to live in seconds. For an OPT pseudo-record this field carries flags.
    std::uint32_t ttl() const noexcept { return ttl_; }

    /// The RDATA bytes.
    boost::span<const unsigned char> rdata() const noexcept
    {
        return boost::span<const unsigned char>(data_ + rdata_offset_, rdlength_);
    }

    /** Decodes RDATA as the typed record `T`, such as `a`, `aaaa` or `mx`.

        `T` provides `static boost::system::result<T> decode(const record&)`.
        The length and structure of RDATA are checked against the type: an A
        record whose RDLENGTH is not 4 fails with `error::malformed_reply`
        rather than decoding to a zero address.
    */
    template <class T>
    boost::system::result<T> as() const
    {
        return T::decode(*this);
    }

    /// The whole message, for decoding compressed names inside RDATA.
    boost::span<const unsigned char> message() const noexcept
    {
        return boost::span<const unsigned char>(data_, size_);
    }

    /// The offset of this record in the message.
    std::size_t offset() const noexcept { return offset_; }

    /// The offset of RDATA in the message.
    std::size_t rdata_offset() const noexcept { return rdata_offset_; }

private:
    friend class record_iterator;
    friend class message_view;
    const unsigned char* data_ = nullptr;
    std::size_t size_ = 0;
    std::size_t offset_ = 0;
    std::size_t rdata_offset_ = 0;
    std::uint32_t ttl_ = 0;
    std::uint16_t rdlength_ = 0;
    rr_type type_ = rr_type::a;
    rr_class class_v_ = rr_class::in;
};

/// Forward iterator over the question section of a parsed message.
class question_iterator {
public:
    using value_type = question_view;
    using reference = question_view;
    using pointer = void;
    using difference_type = std::ptrdiff_t;
    using iterator_category = std::forward_iterator_tag;

    question_iterator() = default;

    BOOST_DNS_DECL question_view operator*() const noexcept;
    BOOST_DNS_DECL question_iterator& operator++() noexcept;
    question_iterator operator++(int) noexcept
    {
        question_iterator old = *this;
        ++*this;
        return old;
    }
    bool operator==(const question_iterator& other) const noexcept
    {
        return offset_ == other.offset_;
    }
    bool operator!=(const question_iterator& other) const noexcept { return !(*this == other); }

private:
    friend class question_range;
    question_iterator(const unsigned char* data, std::size_t size, std::size_t offset) noexcept
        : data_(data), size_(size), offset_(offset)
    {}
    const unsigned char* data_ = nullptr;
    std::size_t size_ = 0;
    std::size_t offset_ = 0;
};

/// Forward iterator over a record section of a parsed message.
class record_iterator {
public:
    using value_type = record;
    using reference = record;
    using pointer = void;
    using difference_type = std::ptrdiff_t;
    using iterator_category = std::forward_iterator_tag;

    record_iterator() = default;

    BOOST_DNS_DECL record operator*() const noexcept;
    BOOST_DNS_DECL record_iterator& operator++() noexcept;
    record_iterator operator++(int) noexcept
    {
        record_iterator old = *this;
        ++*this;
        return old;
    }
    bool operator==(const record_iterator& other) const noexcept
    {
        return offset_ == other.offset_;
    }
    bool operator!=(const record_iterator& other) const noexcept { return !(*this == other); }

private:
    friend class record_range;
    friend class message_view;
    record_iterator(const unsigned char* data, std::size_t size, std::size_t offset) noexcept
        : data_(data), size_(size), offset_(offset)
    {}
    const unsigned char* data_ = nullptr;
    std::size_t size_ = 0;
    std::size_t offset_ = 0;
};

/// The question section of a parsed message.
class question_range {
public:
    question_range() = default;
    question_iterator begin() const noexcept { return question_iterator(data_, size_, begin_); }
    question_iterator end() const noexcept { return question_iterator(data_, size_, end_); }
    std::size_t size() const noexcept { return count_; }
    bool empty() const noexcept { return count_ == 0; }

private:
    friend class message_view;
    question_range(const unsigned char* data, std::size_t size, std::size_t begin, std::size_t end,
                   std::size_t count) noexcept
        : data_(data), size_(size), begin_(begin), end_(end), count_(count)
    {}
    const unsigned char* data_ = nullptr;
    std::size_t size_ = 0;
    std::size_t begin_ = 0;
    std::size_t end_ = 0;
    std::size_t count_ = 0;
};

/// One record section of a parsed message.
class record_range {
public:
    record_range() = default;
    record_iterator begin() const noexcept { return record_iterator(data_, size_, begin_); }
    record_iterator end() const noexcept { return record_iterator(data_, size_, end_); }
    std::size_t size() const noexcept { return count_; }
    bool empty() const noexcept { return count_ == 0; }

private:
    friend class message_view;
    record_range(const unsigned char* data, std::size_t size, std::size_t begin, std::size_t end,
                 std::size_t count) noexcept
        : data_(data), size_(size), begin_(begin), end_(end), count_(count)
    {}
    const unsigned char* data_ = nullptr;
    std::size_t size_ = 0;
    std::size_t begin_ = 0;
    std::size_t end_ = 0;
    std::size_t count_ = 0;
};

/** A non-owning view of a parsed DNS message.

    @ref parse walks the whole message once and rejects anything malformed:
    a section count larger than the bytes present, a record whose RDATA runs
    past the end, an invalid name anywhere, or more than one OPT record. The
    accessors then cannot fail. RDATA contents are not interpreted until a
    record is decoded as a type.

    The view does not own the bytes; it is valid while they are. Bytes after
    the last record are not parsed but remain part of @ref data, since a
    compressed name may refer to them.
*/
class message_view {
public:
    message_view() = default;

    /// Parses `message`, returning a view over it or `error::malformed_reply`.
    BOOST_DNS_DECL static boost::system::result<message_view>
    parse(boost::span<const unsigned char> message) noexcept;

    /// The decoded header.
    dns::header header() const noexcept { return detail::read_header(data_); }

    /// The response code, extended with the high bits from the OPT record when present.
    BOOST_DNS_DECL rcode response_code() const noexcept;

    /// The question section.
    question_range questions() const noexcept
    {
        return question_range(data_, size_, section_begin_[0], section_begin_[1], count_[0]);
    }

    /// The answer section.
    record_range answers() const noexcept { return records(section::answer); }

    /// The authority section.
    record_range authority() const noexcept { return records(section::authority); }

    /// The additional section, including any OPT pseudo-record.
    record_range additional() const noexcept { return records(section::additional); }

    /// A record section; `s` must not be `section::question`.
    BOOST_DNS_DECL record_range records(section s) const noexcept;

    /// The OPT pseudo-record from the additional section, if present.
    BOOST_DNS_DECL std::optional<record> opt() const noexcept;

    /// The whole datagram the view was parsed from.
    boost::span<const unsigned char> data() const noexcept
    {
        return boost::span<const unsigned char>(data_, size_);
    }

    /// The size of the datagram.
    std::size_t size() const noexcept { return size_; }

    /// The offset just past the last record; bytes from here on were not parsed.
    std::size_t parsed_size() const noexcept { return section_begin_[4]; }

private:
    const unsigned char* data_ = nullptr;
    std::size_t size_ = 0;
    std::size_t section_begin_[5] = {0, 0, 0, 0, 0}; // question, answer, authority, additional, end
    std::size_t count_[4] = {0, 0, 0, 0};
    std::size_t opt_offset_ = 0;
    bool has_opt_ = false;
};

} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/impl/message.ipp>
#endif

#endif // BOOST_DNS_MESSAGE_HPP
