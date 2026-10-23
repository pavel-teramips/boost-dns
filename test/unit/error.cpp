//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#include <boost/dns/error.hpp>

#include <boost/core/lightweight_test.hpp>

#include <set>
#include <string>

namespace dns = boost::dns;

int main()
{
    const dns::error all[] = {
        dns::error::name_not_found,    dns::error::no_data,
        dns::error::server_failure,    dns::error::refused,
        dns::error::format_error,      dns::error::not_implemented,
        dns::error::timeout,           dns::error::truncated_tcp_failed,
        dns::error::malformed_reply,   dns::error::name_too_long,
        dns::error::no_nameservers,    dns::error::invalid_name,
        dns::error::message_too_large, dns::error::invalid_record,
    };

    // Implicit conversion to error_code, category identity, and comparison.
    boost::system::error_code ec = dns::error::timeout;
    BOOST_TEST(ec);
    BOOST_TEST(ec == dns::error::timeout);
    BOOST_TEST(ec != dns::error::refused);
    BOOST_TEST(&ec.category() == &dns::get_error_category());
    BOOST_TEST_CSTR_EQ(ec.category().name(), "boost.dns");
    BOOST_TEST(dns::get_error_category() == dns::get_error_category());
    BOOST_TEST(dns::get_error_category() != boost::system::generic_category());
    BOOST_TEST(dns::get_error_category() != boost::system::system_category());

    // A code with the same value in another category is a different error.
    boost::system::error_code other(static_cast<int>(dns::error::timeout),
                                    boost::system::generic_category());
    BOOST_TEST(other != ec);

    // Every code has a distinct, non-empty, human-readable message, and the
    // noexcept overload agrees with the allocating one.
    std::set<std::string> messages;
    for (dns::error e : all) {
        boost::system::error_code c = e;
        const std::string msg = c.message();
        BOOST_TEST(!msg.empty());
        BOOST_TEST(msg.find("unknown") == std::string::npos);
        BOOST_TEST(messages.insert(msg).second);
        char buf[8];
        BOOST_TEST_EQ(
            std::string(dns::get_error_category().message(static_cast<int>(e), buf, sizeof(buf))),
            msg);
    }

    // Values outside the enumeration still produce a message.
    BOOST_TEST(!dns::get_error_category().message(12345).empty());
    BOOST_TEST(!boost::system::error_code().failed());

    return boost::report_errors();
}
