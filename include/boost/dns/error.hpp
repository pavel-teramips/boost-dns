//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_ERROR_HPP
#define BOOST_DNS_ERROR_HPP

#include <boost/dns/detail/config.hpp>

#include <boost/system/error_category.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/is_error_code_enum.hpp>

namespace boost {
namespace dns {

/** Error codes reported by Boost.DNS.

    Cancellation is not listed here: a cancelled operation completes with
    `boost::asio::error::operation_aborted`, like every Asio operation.
*/
enum class error {
    /// The name does not exist (the nameserver answered NXDOMAIN).
    name_not_found = 1,

    /// The name exists but has no records of the requested type (NOERROR without data).
    no_data,

    /// The nameserver failed to process the query (SERVFAIL).
    server_failure,

    /// The nameserver refused the query (REFUSED).
    refused,

    /// The nameserver could not interpret the query (FORMERR).
    format_error,

    /// The nameserver does not implement the requested kind of query (NOTIMP).
    not_implemented,

    /// No nameserver replied within the configured attempts and timeouts.
    timeout,

    /// The UDP reply was truncated and the retry over TCP failed.
    truncated_tcp_failed,

    /// The reply, or a record in it, is malformed and was not decoded.
    malformed_reply,

    /// The name is longer than 255 bytes in wire form.
    name_too_long,

    /// No nameservers are configured.
    no_nameservers,

    /// The text is not a valid DNS name (empty label, bad escape, label over 63 bytes).
    invalid_name,

    /// The message would exceed 65535 bytes, the largest DNS message.
    message_too_large,

    /// The record's data does not fit its type: decoding as another type, or
    /// encoding data the type cannot carry (an empty TXT, a 300-byte character-string).
    invalid_record
};

/// Returns the error category for Boost.DNS error codes.
BOOST_DNS_DECL const boost::system::error_category& get_error_category() noexcept;

/// Makes an `error_code` from a Boost.DNS error.
inline boost::system::error_code make_error_code(error e) noexcept
{
    return boost::system::error_code(static_cast<int>(e), get_error_category());
}

} // namespace dns

namespace system {

template <>
struct is_error_code_enum<::boost::dns::error> {
    static const bool value = true;
};

} // namespace system
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/impl/error.ipp>
#endif

#endif // BOOST_DNS_ERROR_HPP
