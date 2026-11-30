//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// A lookup awaited through std::future, with the io_context on another thread.
//
//   lookup_future www.boost.org

#include <boost/dns.hpp>

#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/use_future.hpp>

#include <iostream>
#include <thread>

int main(int argc, char* argv[])
{
    if (argc != 2) {
        std::cerr << "usage: lookup_future <host>\n";
        return 2;
    }
    boost::asio::io_context ioc;
    auto work = boost::asio::make_work_guard(ioc);
    std::thread runner([&] { ioc.run(); });

    boost::dns::resolver resolver(ioc);
    std::future<boost::dns::lookup_result> f = resolver.async_lookup(argv[1], boost::asio::use_future);
    int status = 0;
    try {
        for (const auto& address : f.get().addresses) {
            std::cout << address << '\n';
        }
    } catch (const boost::system::system_error& e) {
        std::cerr << argv[1] << ": " << e.code().message() << '\n';
        status = 1;
    }
    work.reset();
    runner.join();
    return status;
}
