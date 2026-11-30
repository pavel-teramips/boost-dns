//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// Lookups against the machine's real nameservers. Runs only when the
// environment says BOOST_DNS_LIVE_TEST=1, since it needs the network.

#include <boost/dns.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/core/lightweight_test.hpp>

#include <cstdlib>
#include <iostream>

namespace dns = boost::dns;

int main()
{
    const char* enabled = std::getenv("BOOST_DNS_LIVE_TEST");
    if (enabled == nullptr || std::string(enabled) != "1") {
        std::cout << "skipped: set BOOST_DNS_LIVE_TEST=1 to run\n";
        return 0;
    }

    boost::asio::io_context ioc;
    dns::resolver r(ioc);
    int done = 0;
    r.async_lookup("www.boost.org", [&](boost::system::error_code ec, dns::lookup_result res) {
        BOOST_TEST(!ec);
        BOOST_TEST(!res.addresses.empty());
        ++done;
    });
    r.async_query("boost.org", dns::rr_type::mx, [&](boost::system::error_code ec, dns::response res) {
        BOOST_TEST(!ec);
        BOOST_TEST(res.message().answers().size() > 0);
        ++done;
    });
    r.async_lookup("does-not-exist.invalid", [&](boost::system::error_code ec, dns::lookup_result) {
        BOOST_TEST(ec == dns::error::name_not_found);
        ++done;
    });
    ioc.run();
    BOOST_TEST_EQ(done, 3);
    return boost::report_errors();
}
