//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// Looks up the addresses of the hosts named on the command line, all at once,
// with a completion handler, and gives up on any still running after a few
// seconds.
//
//   lookup www.boost.org github.com localhost

#include <boost/dns.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>

#include <iostream>

int main(int argc, char* argv[])
{
    boost::asio::io_context ioc;
    boost::dns::resolver resolver(ioc); // the system's configuration

    for (int i = 1; i < argc; ++i) {
        const std::string host = argv[i];
        resolver.async_lookup(host, [host](boost::system::error_code ec,
                                           boost::dns::lookup_result result) {
            if (ec) {
                std::cout << host << ": " << ec.message() << '\n';
                return;
            }
            std::cout << host;
            if (result.canonical_name != host) {
                std::cout << " (" << result.canonical_name << ')';
            }
            std::cout << ':';
            for (const auto& address : result.addresses) {
                std::cout << ' ' << address;
            }
            std::cout << '\n';
        });
    }

    // Unlike getaddrinfo, a lookup can be abandoned at any moment.
    boost::asio::steady_timer deadline(ioc, std::chrono::seconds(3));
    deadline.async_wait([&](boost::system::error_code ec) {
        if (!ec) {
            resolver.cancel();
        }
    });
    ioc.run();
}
