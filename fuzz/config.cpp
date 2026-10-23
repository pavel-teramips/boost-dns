//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// Fuzz target for the text parsers: resolv.conf, hosts, resolver options and
// presentation-form names. These never fail on bad input; they must also
// never crash on it, and the name functions must agree with one another.

#include <boost/dns/hosts.hpp>
#include <boost/dns/name.hpp>
#include <boost/dns/resolv_conf.hpp>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

namespace dns = boost::dns;

#define FUZZ_CHECK(cond)                                                                           \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "%s:%d: invariant failed: %s\n", __FILE__, __LINE__, #cond);      \
            std::abort();                                                                          \
        }                                                                                          \
    } while (false)

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    const std::string_view text(reinterpret_cast<const char*>(data), size);

    // resolv.conf, with and without environment overrides.
    {
        const dns::config c = dns::parse_resolv_conf(text);
        FUZZ_CHECK(!c.nameservers.empty());
        FUZZ_CHECK(c.nameservers.size() <= dns::max_nameservers);
        FUZZ_CHECK(c.ndots >= 0 && c.ndots <= 15);
        FUZZ_CHECK(c.attempts >= 1 && c.attempts <= 5);
        FUZZ_CHECK(c.timeout.count() >= 1000 && c.timeout.count() <= 30000);

        dns::resolv_conf_environment env;
        env.localdomain = std::string(text);
        env.res_options = std::string(text);
        const dns::config e = dns::parse_resolv_conf(text, env);
        FUZZ_CHECK(!e.nameservers.empty());

        dns::config o;
        dns::apply_resolver_options(o, text);
    }

    // hosts: every stored name is canonical and findable.
    {
        const dns::hosts_table hosts = dns::parse_hosts(text);
        for (const dns::hosts_entry& entry : hosts.entries()) {
            FUZZ_CHECK(!entry.names.empty());
            for (const std::string& n : entry.names) {
                auto canonical = dns::canonical_name(n);
                FUZZ_CHECK(canonical.has_value() && *canonical == n);
                FUZZ_CHECK(!hosts.find(n).empty());
            }
            FUZZ_CHECK(hosts.find_name(entry.address).has_value());
        }
    }

    // Names: validate, encode and canonicalise agree; canonical form is a fixed point.
    {
        const boost::system::error_code vec = dns::validate_name(text);
        std::vector<unsigned char> wire;
        const boost::system::error_code eec = dns::encode_name(text, wire);
        FUZZ_CHECK(vec == eec);
        auto canonical = dns::canonical_name(text);
        FUZZ_CHECK(canonical.has_value() == !vec);
        if (!vec) {
            FUZZ_CHECK(wire.size() <= dns::max_name_length);
            FUZZ_CHECK(dns::name_equal(text, text));
            FUZZ_CHECK(dns::name_equal(text, *canonical));
            auto again = dns::canonical_name(*canonical);
            FUZZ_CHECK(again.has_value() && *again == *canonical);
            std::string decoded;
            auto end = dns::decode_name(wire, 0, decoded);
            FUZZ_CHECK(end.has_value() && *end == wire.size());
            FUZZ_CHECK(dns::name_equal(decoded, text));
        } else {
            FUZZ_CHECK(wire.empty());
            FUZZ_CHECK(!dns::name_equal(text, text));
        }
    }
    return 0;
}
