//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// Compiled with BOOST_DNS_SEPARATE_COMPILATION and linked against src/src.cpp.
// It touches every out-of-line entry point so that a function left out of
// src.hpp, or declared without BOOST_DNS_DECL, fails to link here.

#include <boost/dns.hpp>

#include <boost/core/lightweight_test.hpp>

#include <string>
#include <vector>

#if !defined(BOOST_DNS_SEPARATE_COMPILATION) || defined(BOOST_DNS_HEADER_ONLY)
#error "this test must be built in separate compilation mode"
#endif

namespace dns = boost::dns;

int main()
{
    boost::system::error_code ec = dns::error::malformed_reply;
    BOOST_TEST(ec == dns::error::malformed_reply);
    BOOST_TEST(!ec.message().empty());

    BOOST_TEST_EQ(dns::to_string(dns::rr_type::a), "A");
    BOOST_TEST_EQ(dns::to_string(dns::rr_class::in), "IN");
    BOOST_TEST_EQ(dns::to_string(dns::rcode::noerror), "NOERROR");
    BOOST_TEST_EQ(dns::to_string(dns::opcode::query), "QUERY");

    std::vector<unsigned char> wire;
    BOOST_TEST(!dns::encode_name("example.com", wire));
    BOOST_TEST(!dns::validate_name("example.com"));
    std::string text;
    BOOST_TEST(dns::decode_name(wire, 0, text).has_value());
    BOOST_TEST(dns::skip_name(wire, 0).has_value());
    BOOST_TEST(dns::name_equal(text, "EXAMPLE.COM."));
    BOOST_TEST(dns::canonical_name("A.B").has_value());

    return boost::report_errors();
}
