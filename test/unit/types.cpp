//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#include <boost/dns/types.hpp>

#include <boost/core/lightweight_test.hpp>

namespace dns = boost::dns;

int main()
{
    // Numeric values are the IANA registry values.
    BOOST_TEST_EQ(static_cast<unsigned>(dns::rr_type::a), 1u);
    BOOST_TEST_EQ(static_cast<unsigned>(dns::rr_type::aaaa), 28u);
    BOOST_TEST_EQ(static_cast<unsigned>(dns::rr_type::srv), 33u);
    BOOST_TEST_EQ(static_cast<unsigned>(dns::rr_type::opt), 41u);
    BOOST_TEST_EQ(static_cast<unsigned>(dns::rr_type::https), 65u);
    BOOST_TEST_EQ(static_cast<unsigned>(dns::rr_type::caa), 257u);
    BOOST_TEST_EQ(static_cast<unsigned>(dns::rr_class::in), 1u);
    BOOST_TEST_EQ(static_cast<unsigned>(dns::rcode::nxdomain), 3u);
    BOOST_TEST_EQ(static_cast<unsigned>(dns::rcode::badvers), 16u);
    BOOST_TEST_EQ(static_cast<unsigned>(dns::opcode::update), 5u);

    // Mnemonics, and RFC 3597 names for unknown values.
    BOOST_TEST_EQ(dns::to_string(dns::rr_type::a), "A");
    BOOST_TEST_EQ(dns::to_string(dns::rr_type::aaaa), "AAAA");
    BOOST_TEST_EQ(dns::to_string(dns::rr_type::mx), "MX");
    BOOST_TEST_EQ(dns::to_string(dns::rr_type::caa), "CAA");
    BOOST_TEST_EQ(dns::to_string(dns::rr_type(65280)), "TYPE65280");
    BOOST_TEST_EQ(dns::to_string(dns::rr_class::in), "IN");
    BOOST_TEST_EQ(dns::to_string(dns::rr_class(1232)), "CLASS1232");
    BOOST_TEST_EQ(dns::to_string(dns::rcode::noerror), "NOERROR");
    BOOST_TEST_EQ(dns::to_string(dns::rcode::servfail), "SERVFAIL");
    BOOST_TEST_EQ(dns::to_string(dns::rcode(4095)), "RCODE4095");
    BOOST_TEST_EQ(dns::to_string(dns::opcode::query), "QUERY");
    BOOST_TEST_EQ(dns::to_string(dns::opcode(15)), "OPCODE15");

    // Limits from RFC 1035.
    BOOST_TEST_EQ(dns::max_label_length, 63u);
    BOOST_TEST_EQ(dns::max_name_length, 255u);
    BOOST_TEST_EQ(dns::header_size, 12u);
    BOOST_TEST_EQ(dns::max_message_size, 65535u);
    BOOST_TEST_EQ(dns::default_port, 53u);

    return boost::report_errors();
}
