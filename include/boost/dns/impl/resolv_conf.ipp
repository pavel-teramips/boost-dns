//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_IMPL_RESOLV_CONF_IPP
#define BOOST_DNS_IMPL_RESOLV_CONF_IPP

#include <boost/dns/detail/address.hpp>
#include <boost/dns/detail/text.hpp>
#include <boost/dns/resolv_conf.hpp>

#include <boost/system/error_code.hpp>

namespace boost {
namespace dns {
namespace detail {

// glibc's limits: RES_MAXNDOTS, RES_MAXRETRANS, RES_MAXRETRY.
constexpr long max_ndots = 15;
constexpr long max_timeout_seconds = 30;
constexpr long max_attempts = 5;

inline long clamp(long v, long lo, long hi) noexcept
{
    return v < lo ? lo : (v > hi ? hi : v);
}

inline void apply_option(config& c, std::string_view token)
{
    if (starts_with(token, "ndots:")) {
        c.ndots = static_cast<int>(clamp(parse_int(token.substr(6)), 0, max_ndots));
    } else if (starts_with(token, "timeout:")) {
        c.timeout = std::chrono::seconds(clamp(parse_int(token.substr(8)), 1, max_timeout_seconds));
    } else if (starts_with(token, "attempts:")) {
        c.attempts = static_cast<int>(clamp(parse_int(token.substr(9)), 1, max_attempts));
    } else if (token == "rotate") {
        c.rotate = true;
    } else if (token == "edns0") {
        c.edns0 = true;
    } else if (token == "single-request" || token == "single-request-reopen") {
        c.single_request = true;
    }
    // use-vc, no-tld-query, trust-ad, no-reload, no-aaaa, inet6, debug and
    // anything unknown are ignored.
}

} // namespace detail

void apply_resolver_options(config& c, std::string_view options)
{
    for (std::string_view token : detail::split_fields(options)) {
        detail::apply_option(c, token);
    }
}

config parse_resolv_conf(std::string_view text, const resolv_conf_environment& env)
{
    config c;
    detail::for_each_line(text, [&c](std::string_view line) {
        line = detail::strip_comment(line, "#;");
        const std::vector<std::string_view> tokens = detail::split_fields(line);
        if (tokens.empty()) {
            return;
        }
        const std::string_view keyword = tokens[0];
        if (keyword == "nameserver") {
            if (tokens.size() < 2 || c.nameservers.size() >= max_nameservers) {
                return;
            }
            boost::system::error_code ec;
            const boost::asio::ip::address address = detail::parse_address(tokens[1], ec);
            if (ec) {
                return;
            }
            endpoint e;
            e.address = address;
            c.nameservers.push_back(e);
        } else if (keyword == "domain") {
            c.search.clear();
            if (tokens.size() >= 2) {
                c.search.emplace_back(tokens[1]);
            }
        } else if (keyword == "search") {
            c.search.clear();
            for (std::size_t i = 1; i < tokens.size(); ++i) {
                c.search.emplace_back(tokens[i]);
            }
        } else if (keyword == "options") {
            for (std::size_t i = 1; i < tokens.size(); ++i) {
                detail::apply_option(c, tokens[i]);
            }
        }
        // sortlist, lookup, family and unknown keywords are ignored.
    });

    if (env.localdomain.has_value()) {
        c.search.clear();
        for (std::string_view d : detail::split_fields(*env.localdomain)) {
            c.search.emplace_back(d);
        }
    }
    if (env.res_options.has_value()) {
        apply_resolver_options(c, *env.res_options);
    }
    if (c.nameservers.empty()) {
        endpoint loopback;
        loopback.address = boost::asio::ip::make_address_v4("127.0.0.1");
        c.nameservers.push_back(loopback);
    }
    return c;
}

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_IMPL_RESOLV_CONF_IPP
