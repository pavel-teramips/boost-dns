//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_TYPES_HPP
#define BOOST_DNS_TYPES_HPP

#include <boost/dns/detail/config.hpp>

#include <cstddef>
#include <cstdint>
#include <string>

namespace boost {
namespace dns {

/// The longest label in a name, in bytes (RFC 1035 section 2.3.4).
constexpr std::size_t max_label_length = 63;

/// The longest name in wire form, in bytes, including the length octets and the root
/// (RFC 1035 section 2.3.4).
constexpr std::size_t max_name_length = 255;

/// The size of a message header (RFC 1035 section 4.1.1).
constexpr std::size_t header_size = 12;

/// The largest DNS message: the two-byte length prefix of a TCP stream limits it.
constexpr std::size_t max_message_size = 65535;

/// The standard DNS port.
constexpr std::uint16_t default_port = 53;

/** Resource record types (RFC 1035 section 3.2.2 and later registrations).

    The enumeration is open: `rr_type(65)` names the HTTPS type whether or not
    the enumerator exists, and unknown types decode to raw RDATA.
*/
enum class rr_type : std::uint16_t {
    a = 1,
    ns = 2,
    cname = 5,
    soa = 6,
    ptr = 12,
    hinfo = 13,
    mx = 15,
    txt = 16,
    rp = 17,
    afsdb = 18,
    aaaa = 28,
    loc = 29,
    srv = 33,
    naptr = 35,
    kx = 36,
    cert = 37,
    dname = 39,
    opt = 41,
    ds = 43,
    sshfp = 44,
    ipseckey = 45,
    rrsig = 46,
    nsec = 47,
    dnskey = 48,
    dhcid = 49,
    nsec3 = 50,
    nsec3param = 51,
    tlsa = 52,
    smimea = 53,
    cds = 59,
    cdnskey = 60,
    openpgpkey = 61,
    csync = 62,
    zonemd = 63,
    svcb = 64,
    https = 65,
    eui48 = 108,
    eui64 = 109,
    tkey = 249,
    tsig = 250,
    ixfr = 251,
    axfr = 252,
    any = 255,
    uri = 256,
    caa = 257
};

/// Resource record classes (RFC 1035 section 3.2.4).
enum class rr_class : std::uint16_t { in = 1, ch = 3, hs = 4, none = 254, any = 255 };

/** Response codes (RFC 1035 section 4.1.1, extended by RFC 6891).

    The value is 12 bits wide: the low four come from the header and the high
    eight from the OPT pseudo-record when present.
*/
enum class rcode : std::uint16_t {
    noerror = 0,
    formerr = 1,
    servfail = 2,
    nxdomain = 3,
    notimp = 4,
    refused = 5,
    yxdomain = 6,
    yxrrset = 7,
    nxrrset = 8,
    notauth = 9,
    notzone = 10,
    badvers = 16
};

/// Operation codes (RFC 1035 section 4.1.1).
enum class opcode : std::uint8_t { query = 0, iquery = 1, status = 2, notify = 4, update = 5 };

/// The mnemonic of a record type ("A", "AAAA", "MX"), or "TYPEnnn" for a type
/// without one (RFC 3597 section 5).
BOOST_DNS_DECL std::string to_string(rr_type t);

/// The mnemonic of a class ("IN", "CH"), or "CLASSnnn" for a class without one.
BOOST_DNS_DECL std::string to_string(rr_class c);

/// The mnemonic of a response code ("NOERROR", "NXDOMAIN"), or "RCODEnnn".
BOOST_DNS_DECL std::string to_string(rcode r);

/// The mnemonic of an operation code ("QUERY", "UPDATE"), or "OPCODEnnn".
BOOST_DNS_DECL std::string to_string(opcode o);

} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/impl/types.ipp>
#endif

#endif // BOOST_DNS_TYPES_HPP
