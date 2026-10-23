//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_RDATA_HPP
#define BOOST_DNS_RDATA_HPP

#include <boost/dns/detail/config.hpp>
#include <boost/dns/encoder.hpp>
#include <boost/dns/error.hpp>
#include <boost/dns/message.hpp>
#include <boost/dns/types.hpp>

#include <boost/asio/ip/address_v4.hpp>
#include <boost/asio/ip/address_v6.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <cstdint>
#include <string>
#include <vector>

namespace boost {
namespace dns {

/** @file
    Typed record data.

    Each type below is an aggregate with a `type` constant, a `decode` that
    checks RDLENGTH and the layout of RDATA against the type (a short or long
    A record is `error::malformed_reply`, never a zero address), and an
    `encode` used by @ref encoder. `record::as<T>()` and `encoder::answer`
    and friends are the usual entry points; a record of another type than
    `T` decodes to `error::invalid_record`.

    Names inside RDATA are compressed on output only for the RFC 1035 types
    (CNAME, NS, PTR, MX, SOA), as RFC 3597 section 4 requires; on input,
    compression is accepted in any of them.
*/

/// An IPv4 address (RFC 1035 section 3.4.1).
struct a {
    static constexpr rr_type type = rr_type::a;

    boost::asio::ip::address_v4 address;

    BOOST_DNS_DECL static boost::system::result<a> decode(const record& r);
    BOOST_DNS_DECL static boost::system::error_code encode(const a& v, rdata_writer& w);
};

/// An IPv6 address (RFC 3596).
struct aaaa {
    static constexpr rr_type type = rr_type::aaaa;

    boost::asio::ip::address_v6 address;

    BOOST_DNS_DECL static boost::system::result<aaaa> decode(const record& r);
    BOOST_DNS_DECL static boost::system::error_code encode(const aaaa& v, rdata_writer& w);
};

/// The canonical name of an alias (RFC 1035 section 3.3.1).
struct cname {
    static constexpr rr_type type = rr_type::cname;

    std::string name;

    BOOST_DNS_DECL static boost::system::result<cname> decode(const record& r);
    BOOST_DNS_DECL static boost::system::error_code encode(const cname& v, rdata_writer& w);
};

/// An authoritative nameserver (RFC 1035 section 3.3.11).
struct ns {
    static constexpr rr_type type = rr_type::ns;

    std::string name;

    BOOST_DNS_DECL static boost::system::result<ns> decode(const record& r);
    BOOST_DNS_DECL static boost::system::error_code encode(const ns& v, rdata_writer& w);
};

/// A pointer to another name, used for reverse lookups (RFC 1035 section 3.3.12).
struct ptr {
    static constexpr rr_type type = rr_type::ptr;

    std::string name;

    BOOST_DNS_DECL static boost::system::result<ptr> decode(const record& r);
    BOOST_DNS_DECL static boost::system::error_code encode(const ptr& v, rdata_writer& w);
};

/// A mail exchange (RFC 1035 section 3.3.9).
struct mx {
    static constexpr rr_type type = rr_type::mx;

    /// Lower values are preferred.
    std::uint16_t preference = 0;

    /// The host willing to act as mail exchange.
    std::string exchange;

    BOOST_DNS_DECL static boost::system::result<mx> decode(const record& r);
    BOOST_DNS_DECL static boost::system::error_code encode(const mx& v, rdata_writer& w);
};

/// Text strings (RFC 1035 section 3.3.14): one or more character-strings of up to 255 bytes.
struct txt {
    static constexpr rr_type type = rr_type::txt;

    std::vector<std::string> strings;

    BOOST_DNS_DECL static boost::system::result<txt> decode(const record& r);
    BOOST_DNS_DECL static boost::system::error_code encode(const txt& v, rdata_writer& w);
};

/// The location of a service (RFC 2782).
struct srv {
    static constexpr rr_type type = rr_type::srv;

    /// Lower values are tried first.
    std::uint16_t priority = 0;

    /// Relative weight among targets of equal priority.
    std::uint16_t weight = 0;

    /// The port of the service on the target.
    std::uint16_t port = 0;

    /// The host providing the service; `.` means the service is not available.
    std::string target;

    BOOST_DNS_DECL static boost::system::result<srv> decode(const record& r);
    BOOST_DNS_DECL static boost::system::error_code encode(const srv& v, rdata_writer& w);
};

/// The start of a zone of authority (RFC 1035 section 3.3.13).
struct soa {
    static constexpr rr_type type = rr_type::soa;

    /// The primary nameserver of the zone.
    std::string mname;

    /// The mailbox of the person responsible, with the `@` encoded as a label separator.
    std::string rname;

    std::uint32_t serial = 0;
    std::uint32_t refresh = 0;
    std::uint32_t retry = 0;
    std::uint32_t expire = 0;

    /// The minimum TTL, which RFC 2308 makes the TTL of negative answers.
    std::uint32_t minimum = 0;

    BOOST_DNS_DECL static boost::system::result<soa> decode(const record& r);
    BOOST_DNS_DECL static boost::system::error_code encode(const soa& v, rdata_writer& w);
};

/// Certification authority authorization (RFC 8659).
struct caa {
    static constexpr rr_type type = rr_type::caa;

    /// Bit 7 (value 128) is the issuer-critical flag.
    std::uint8_t flags = 0;

    /// The property tag, 1 to 255 bytes, such as `issue` or `iodef`.
    std::string tag;

    /// The property value.
    std::string value;

    BOOST_DNS_DECL static boost::system::result<caa> decode(const record& r);
    BOOST_DNS_DECL static boost::system::error_code encode(const caa& v, rdata_writer& w);
};

/// One option of an OPT pseudo-record (RFC 6891 section 6.1.2).
struct edns_option {
    std::uint16_t code = 0;
    std::vector<unsigned char> data;
};

/** The OPT pseudo-record (RFC 6891).

    The fixed fields live in the record's class and TTL rather than in RDATA,
    so an OPT record is encoded with @ref encoder::opt rather than with the
    typed `answer`/`additional` overloads.
*/
struct opt {
    static constexpr rr_type type = rr_type::opt;

    /// The largest UDP payload the sender can reassemble.
    std::uint16_t udp_payload = 1232;

    /// The high eight bits of the response code.
    std::uint8_t extended_rcode = 0;

    /// The EDNS version; only 0 is defined.
    std::uint8_t version = 0;

    /// The DO bit: DNSSEC records are wanted.
    bool dnssec_ok = false;

    /// The remaining 15 flag bits, all reserved.
    std::uint16_t flags = 0;

    std::vector<edns_option> options;

    BOOST_DNS_DECL static boost::system::result<opt> decode(const record& r);
};

} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/impl/rdata.ipp>
#endif

#endif // BOOST_DNS_RDATA_HPP
