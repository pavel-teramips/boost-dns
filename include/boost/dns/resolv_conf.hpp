//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_RESOLV_CONF_HPP
#define BOOST_DNS_RESOLV_CONF_HPP

#include <boost/dns/config.hpp>
#include <boost/dns/detail/config.hpp>

#include <optional>
#include <string>
#include <string_view>

namespace boost {
namespace dns {

/// The environment variables glibc's resolver honours, as read by the caller.
struct resolv_conf_environment {
    /// `LOCALDOMAIN`: replaces the search list with these space-separated domains.
    std::optional<std::string> localdomain;

    /// `RES_OPTIONS`: options applied after the file, in `options` line syntax.
    std::optional<std::string> res_options;
};

/// The largest number of `nameserver` lines honoured, glibc's `MAXNS`.
constexpr std::size_t max_nameservers = 3;

/** Parses the text of `resolv.conf` the way glibc does (resolv.conf(5)).

    Honoured: `nameserver` (the first three), `domain` and `search` (the last
    one wins), and `options` with `ndots:n` (0 to 15), `timeout:n` (1 to 30
    seconds), `attempts:n` (1 to 5), `rotate`, `edns0`, `single-request` and
    `single-request-reopen`. Values outside those ranges are clamped. Other
    keywords and options are ignored, as glibc ignores what it does not know.
    A `#` or `;` starts a comment. With no usable `nameserver` line the result
    names `127.0.0.1:53`.

    When `env` carries `LOCALDOMAIN` it replaces the search list; `RES_OPTIONS`
    is applied last. The hosts table is left empty.

    Never fails: a file that cannot be parsed yields the defaults.
*/
BOOST_DNS_DECL config parse_resolv_conf(std::string_view text,
                                        const resolv_conf_environment& env = {});

/// Applies options in `options` line syntax (`ndots:2 rotate ...`) to `c`.
BOOST_DNS_DECL void apply_resolver_options(config& c, std::string_view options);

} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/impl/resolv_conf.ipp>
#endif

#endif // BOOST_DNS_RESOLV_CONF_HPP
