//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_IMPL_TYPES_IPP
#define BOOST_DNS_IMPL_TYPES_IPP

#include <boost/dns/types.hpp>

namespace boost {
namespace dns {

std::string to_string(rr_type t)
{
    switch (t) {
    case rr_type::a:
        return "A";
    case rr_type::ns:
        return "NS";
    case rr_type::cname:
        return "CNAME";
    case rr_type::soa:
        return "SOA";
    case rr_type::ptr:
        return "PTR";
    case rr_type::hinfo:
        return "HINFO";
    case rr_type::mx:
        return "MX";
    case rr_type::txt:
        return "TXT";
    case rr_type::rp:
        return "RP";
    case rr_type::afsdb:
        return "AFSDB";
    case rr_type::aaaa:
        return "AAAA";
    case rr_type::loc:
        return "LOC";
    case rr_type::srv:
        return "SRV";
    case rr_type::naptr:
        return "NAPTR";
    case rr_type::kx:
        return "KX";
    case rr_type::cert:
        return "CERT";
    case rr_type::dname:
        return "DNAME";
    case rr_type::opt:
        return "OPT";
    case rr_type::ds:
        return "DS";
    case rr_type::sshfp:
        return "SSHFP";
    case rr_type::ipseckey:
        return "IPSECKEY";
    case rr_type::rrsig:
        return "RRSIG";
    case rr_type::nsec:
        return "NSEC";
    case rr_type::dnskey:
        return "DNSKEY";
    case rr_type::dhcid:
        return "DHCID";
    case rr_type::nsec3:
        return "NSEC3";
    case rr_type::nsec3param:
        return "NSEC3PARAM";
    case rr_type::tlsa:
        return "TLSA";
    case rr_type::smimea:
        return "SMIMEA";
    case rr_type::cds:
        return "CDS";
    case rr_type::cdnskey:
        return "CDNSKEY";
    case rr_type::openpgpkey:
        return "OPENPGPKEY";
    case rr_type::csync:
        return "CSYNC";
    case rr_type::zonemd:
        return "ZONEMD";
    case rr_type::svcb:
        return "SVCB";
    case rr_type::https:
        return "HTTPS";
    case rr_type::eui48:
        return "EUI48";
    case rr_type::eui64:
        return "EUI64";
    case rr_type::tkey:
        return "TKEY";
    case rr_type::tsig:
        return "TSIG";
    case rr_type::ixfr:
        return "IXFR";
    case rr_type::axfr:
        return "AXFR";
    case rr_type::any:
        return "ANY";
    case rr_type::uri:
        return "URI";
    case rr_type::caa:
        return "CAA";
    default:
        return "TYPE" + std::to_string(static_cast<unsigned>(t));
    }
}

std::string to_string(rr_class c)
{
    switch (c) {
    case rr_class::in:
        return "IN";
    case rr_class::ch:
        return "CH";
    case rr_class::hs:
        return "HS";
    case rr_class::none:
        return "NONE";
    case rr_class::any:
        return "ANY";
    default:
        return "CLASS" + std::to_string(static_cast<unsigned>(c));
    }
}

std::string to_string(rcode r)
{
    switch (r) {
    case rcode::noerror:
        return "NOERROR";
    case rcode::formerr:
        return "FORMERR";
    case rcode::servfail:
        return "SERVFAIL";
    case rcode::nxdomain:
        return "NXDOMAIN";
    case rcode::notimp:
        return "NOTIMP";
    case rcode::refused:
        return "REFUSED";
    case rcode::yxdomain:
        return "YXDOMAIN";
    case rcode::yxrrset:
        return "YXRRSET";
    case rcode::nxrrset:
        return "NXRRSET";
    case rcode::notauth:
        return "NOTAUTH";
    case rcode::notzone:
        return "NOTZONE";
    case rcode::badvers:
        return "BADVERS";
    default:
        return "RCODE" + std::to_string(static_cast<unsigned>(r));
    }
}

std::string to_string(opcode o)
{
    switch (o) {
    case opcode::query:
        return "QUERY";
    case opcode::iquery:
        return "IQUERY";
    case opcode::status:
        return "STATUS";
    case opcode::notify:
        return "NOTIFY";
    case opcode::update:
        return "UPDATE";
    default:
        return "OPCODE" + std::to_string(static_cast<unsigned>(o));
    }
}

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_IMPL_TYPES_IPP
