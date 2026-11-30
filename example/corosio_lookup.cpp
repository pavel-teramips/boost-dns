//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// The resolver on Boost.Corosio: each host looked up in a coroutine of its
// own, with Corosio's timeout cancelling a lookup that takes too long.
//
//   corosio_lookup www.boost.org github.com

#include <boost/dns/corosio_resolver.hpp>

#include <boost/capy/cond.hpp>
#include <boost/capy/ex/run_async.hpp>
#include <boost/capy/task.hpp>
#include <boost/corosio/io_context.hpp>
#include <boost/corosio/timeout.hpp>

#include <chrono>
#include <iostream>
#include <string>

namespace capy = boost::capy;
namespace corosio = boost::corosio;

capy::task<> resolve(boost::dns::corosio_resolver& resolver, std::string host)
{
    auto [ec, result] = co_await corosio::timeout(resolver.lookup(host), std::chrono::seconds(3));
    if (ec == capy::cond::timeout) {
        std::cout << host << ": timed out\n";
        co_return;
    }
    if (ec) {
        std::cout << host << ": " << ec.message() << '\n';
        co_return;
    }
    for (const auto& address : result.addresses) {
        std::cout << host << ": " << address << '\n';
    }
}

int main(int argc, char* argv[])
{
    corosio::io_context ioc;
    boost::dns::corosio_resolver resolver(ioc);
    for (int i = 1; i < argc; ++i) {
        capy::run_async(ioc.get_executor())(resolve(resolver, argv[i]));
    }
    ioc.run();
}
