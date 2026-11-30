//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// The sans-I/O core driven by a bare poll(2) loop, without Asio's I/O: what a
// program with an event loop of its own (epoll, io_uring, a game loop) does.
// UDP only, for brevity; a truncated reply ends the lookup with an error here.
//
//   core_poll www.boost.org

#include <boost/dns/core/lookup.hpp>
#include <boost/dns/system.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <iostream>
#include <map>
#include <random>
#include <vector>

namespace core = boost::dns::core;

namespace {

int open_connected(const boost::dns::endpoint& server)
{
    sockaddr_storage address{};
    socklen_t length = 0;
    if (server.address.is_v4()) {
        auto* in = reinterpret_cast<sockaddr_in*>(&address);
        in->sin_family = AF_INET;
        in->sin_port = htons(server.port);
        const auto bytes = server.address.to_v4().to_bytes();
        std::copy(bytes.begin(), bytes.end(), reinterpret_cast<unsigned char*>(&in->sin_addr));
        length = sizeof(sockaddr_in);
    } else {
        auto* in6 = reinterpret_cast<sockaddr_in6*>(&address);
        in6->sin6_family = AF_INET6;
        in6->sin6_port = htons(server.port);
        in6->sin6_scope_id = server.address.to_v6().scope_id();
        const auto bytes = server.address.to_v6().to_bytes();
        std::copy(bytes.begin(), bytes.end(), in6->sin6_addr.s6_addr);
        length = sizeof(sockaddr_in6);
    }
    const int fd = ::socket(address.ss_family, SOCK_DGRAM, 0);
    if (fd < 0) {
        return -1;
    }
    // fcntl rather than SOCK_NONBLOCK, which macOS does not have.
    ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL) | O_NONBLOCK);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&address), length) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc != 2) {
        std::cerr << "usage: core_poll <host>\n";
        return 2;
    }
    std::random_device random;
    core::lookup lookup(boost::dns::system_config(), argv[1], {},
                        [&random] { return static_cast<std::uint16_t>(random()); });
    std::map<core::channel_id, int> sockets;

    lookup.start(core::clock_type::now());
    for (;;) {
        while (auto a = lookup.next_action()) {
            switch (a->type) {
            case core::action_type::open_udp: {
                const int fd = open_connected(a->server);
                sockets[a->channel] = fd;
                if (fd < 0) {
                    lookup.on_error(core::clock_type::now(), a->channel,
                                    boost::asio::error::network_unreachable);
                }
                break;
            }
            case core::action_type::open_tcp:
                lookup.on_error(core::clock_type::now(), a->channel,
                                boost::asio::error::operation_not_supported);
                break;
            case core::action_type::send:
                if (sockets[a->channel] >= 0) {
                    ::send(sockets[a->channel], a->data.data(), a->data.size(), 0);
                }
                break;
            case core::action_type::close:
                if (sockets[a->channel] >= 0) {
                    ::close(sockets[a->channel]);
                }
                sockets.erase(a->channel);
                break;
            case core::action_type::done:
                break;
            }
        }
        if (lookup.done()) {
            break;
        }

        std::vector<pollfd> fds;
        std::vector<core::channel_id> ids;
        for (const auto& s : sockets) {
            if (s.second >= 0) {
                fds.push_back({s.second, POLLIN, 0});
                ids.push_back(s.first);
            }
        }
        const auto wait = std::chrono::duration_cast<std::chrono::milliseconds>(
            *lookup.deadline() - core::clock_type::now());
        ::poll(fds.data(), fds.size(), static_cast<int>(std::max<long long>(wait.count(), 0)));

        const auto now = core::clock_type::now();
        for (std::size_t i = 0; i < fds.size(); ++i) {
            if (!(fds[i].revents & (POLLIN | POLLERR))) {
                continue;
            }
            unsigned char buffer[1232];
            const ssize_t n = ::recv(fds[i].fd, buffer, sizeof(buffer), 0);
            if (n < 0) {
                lookup.on_error(now, ids[i], boost::system::error_code(errno, boost::system::system_category()));
            } else {
                lookup.on_datagram(now, ids[i], boost::span<const unsigned char>(buffer, static_cast<std::size_t>(n)));
            }
        }
        lookup.on_timeout(now);
    }

    if (lookup.error()) {
        std::cerr << argv[1] << ": " << lookup.error().message() << '\n';
        return 1;
    }
    for (const auto& address : lookup.result().addresses) {
        std::cout << address << '\n';
    }
}
