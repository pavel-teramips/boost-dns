//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// Asks for one type of record and prints the answer section, a small dig.
//
//   query boost.org MX
//   query _xmpp-server._tcp.jabber.org SRV

#include <boost/dns.hpp>

#include <boost/asio/io_context.hpp>

#include <iostream>
#include <map>
#include <string>

namespace dns = boost::dns;

namespace {

void print(const dns::record& r)
{
    std::cout << r.name() << '\t' << r.ttl() << '\t' << dns::to_string(r.type()) << '\t';
    switch (r.type()) {
    case dns::rr_type::a:
        if (auto v = r.as<dns::a>()) {
            std::cout << v->address;
        }
        break;
    case dns::rr_type::aaaa:
        if (auto v = r.as<dns::aaaa>()) {
            std::cout << v->address;
        }
        break;
    case dns::rr_type::cname:
        if (auto v = r.as<dns::cname>()) {
            std::cout << v->name;
        }
        break;
    case dns::rr_type::mx:
        if (auto v = r.as<dns::mx>()) {
            std::cout << v->preference << ' ' << v->exchange;
        }
        break;
    case dns::rr_type::srv:
        if (auto v = r.as<dns::srv>()) {
            std::cout << v->priority << ' ' << v->weight << ' ' << v->port << ' ' << v->target;
        }
        break;
    case dns::rr_type::txt:
        if (auto v = r.as<dns::txt>()) {
            for (const auto& s : v->strings) {
                std::cout << '"' << s << "\" ";
            }
        }
        break;
    default:
        std::cout << r.rdata().size() << " bytes";
        break;
    }
    std::cout << '\n';
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc != 3) {
        std::cerr << "usage: query <name> <A|AAAA|CNAME|MX|NS|SRV|TXT|SOA|CAA>\n";
        return 2;
    }
    const std::map<std::string, dns::rr_type> types = {
        {"A", dns::rr_type::a},   {"AAAA", dns::rr_type::aaaa}, {"CNAME", dns::rr_type::cname},
        {"MX", dns::rr_type::mx}, {"NS", dns::rr_type::ns},     {"SRV", dns::rr_type::srv},
        {"TXT", dns::rr_type::txt}, {"SOA", dns::rr_type::soa}, {"CAA", dns::rr_type::caa}};
    const auto type = types.find(argv[2]);
    if (type == types.end()) {
        std::cerr << "unknown type " << argv[2] << '\n';
        return 2;
    }

    boost::asio::io_context ioc;
    dns::resolver resolver(ioc);
    int status = 0;
    resolver.async_query(argv[1], type->second, [&](boost::system::error_code ec, dns::response r) {
        if (!r.empty()) {
            std::cout << ";; " << dns::to_string(r.response_code()) << " from "
                      << dns::to_string(r.server()) << (r.tcp() ? " over TCP" : "") << " in "
                      << std::chrono::duration_cast<std::chrono::milliseconds>(r.round_trip()).count()
                      << " ms\n";
            for (const dns::record rec : r.message().answers()) {
                print(rec);
            }
        }
        if (ec) {
            std::cerr << argv[1] << ": " << ec.message() << '\n';
            status = 1;
        }
    });
    ioc.run();
    return status;
}
