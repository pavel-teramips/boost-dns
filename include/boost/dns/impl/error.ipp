//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_IMPL_ERROR_IPP
#define BOOST_DNS_IMPL_ERROR_IPP

#include <boost/dns/error.hpp>

#include <cstring>
#include <string>

namespace boost {
namespace dns {
namespace detail {

class error_category_impl : public boost::system::error_category {
public:
    // A fixed identifier makes the category compare equal across shared objects.
    BOOST_SYSTEM_CONSTEXPR error_category_impl() noexcept
        : boost::system::error_category(0x5b9d2c8a1f3e7046ULL)
    {}

    const char* name() const noexcept override { return "boost.dns"; }

    std::string message(int ev) const override { return message(ev, nullptr, 0); }

    char const* message(int ev, char* buffer, std::size_t len) const noexcept override
    {
        (void)buffer;
        (void)len;
        switch (static_cast<error>(ev)) {
        case error::name_not_found:
            return "the name does not exist (NXDOMAIN)";
        case error::no_data:
            return "the name exists but has no records of the requested type";
        case error::server_failure:
            return "the nameserver failed to process the query (SERVFAIL)";
        case error::refused:
            return "the nameserver refused the query (REFUSED)";
        case error::format_error:
            return "the nameserver could not interpret the query (FORMERR)";
        case error::not_implemented:
            return "the nameserver does not implement this kind of query (NOTIMP)";
        case error::timeout:
            return "no nameserver replied in time";
        case error::truncated_tcp_failed:
            return "the reply was truncated and the retry over TCP failed";
        case error::malformed_reply:
            return "the reply is malformed";
        case error::name_too_long:
            return "the name is longer than 255 bytes in wire form";
        case error::no_nameservers:
            return "no nameservers are configured";
        case error::invalid_name:
            return "the text is not a valid DNS name";
        case error::message_too_large:
            return "the message would exceed 65535 bytes";
        case error::invalid_record:
            return "the record's data does not fit its type";
        default:
            return "unknown boost.dns error";
        }
    }
};

} // namespace detail

const boost::system::error_category& get_error_category() noexcept
{
    static const detail::error_category_impl instance;
    return instance;
}

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_IMPL_ERROR_IPP
