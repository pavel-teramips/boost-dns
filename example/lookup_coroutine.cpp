//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// A lookup in a C++20 coroutine, raced against a timeout with the || operator
// of Asio's awaitable operators: whichever finishes first cancels the other,
// and the resolver's cancellation is immediate.
//
//   lookup_coroutine www.boost.org

#include <boost/dns.hpp>

#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/use_awaitable.hpp>

#include <iostream>
#include <string>

namespace asio = boost::asio;
using namespace asio::experimental::awaitable_operators;

asio::awaitable<void> resolve(std::string host)
{
    auto ex = co_await asio::this_coro::executor;
    boost::dns::resolver resolver(ex);
    asio::steady_timer timeout(ex, std::chrono::seconds(2));

    auto result = co_await (resolver.async_lookup(host, asio::use_awaitable) ||
                            timeout.async_wait(asio::use_awaitable));
    if (result.index() == 1) {
        std::cout << host << ": timed out\n";
        co_return;
    }
    for (const auto& address : std::get<0>(result).addresses) {
        std::cout << host << ": " << address << '\n';
    }
}

int main(int argc, char* argv[])
{
    asio::io_context ioc;
    for (int i = 1; i < argc; ++i) {
        asio::co_spawn(ioc, resolve(argv[i]), [host = std::string(argv[i])](std::exception_ptr e) {
            if (!e) {
                return;
            }
            try {
                std::rethrow_exception(e);
            } catch (const boost::system::system_error& err) {
                std::cout << host << ": " << err.code().message() << '\n';
            }
        });
    }
    ioc.run();
}
