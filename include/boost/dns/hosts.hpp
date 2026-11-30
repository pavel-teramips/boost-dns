//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_HOSTS_HPP
#define BOOST_DNS_HOSTS_HPP

#include <boost/dns/detail/config.hpp>

#include <boost/asio/ip/address.hpp>

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace boost {
namespace dns {

/// One line of a hosts file: an address and the names it answers for.
struct hosts_entry {
    boost::asio::ip::address address;

    /// The canonical name first, then aliases, in canonical presentation form.
    std::vector<std::string> names;
};

/** The static name table of a hosts file (`/etc/hosts`, or
    `%SystemRoot%\System32\drivers\etc\hosts` on Windows).

    Lookups ignore case and a trailing dot, as glibc's `files` source does. A
    name listed on several lines answers with every address, in file order.
*/
class hosts_table {
public:
    /** Adds an entry. Names that are not valid DNS names are dropped; an
        entry left without names is not added.
        @return Whether the entry was added.
    */
    BOOST_DNS_DECL bool add(hosts_entry entry);

    /// The addresses of every line naming `name`, in file order, without duplicates.
    BOOST_DNS_DECL std::vector<boost::asio::ip::address> find(std::string_view name) const;

    /// The canonical name (the first name) of the first line naming `name`, if any.
    BOOST_DNS_DECL std::optional<std::string> find_canonical(std::string_view name) const;

    /// The canonical name of the first line with `address`, if any.
    BOOST_DNS_DECL std::optional<std::string>
    find_name(const boost::asio::ip::address& address) const;

    /// All entries in file order.
    const std::vector<hosts_entry>& entries() const noexcept { return entries_; }

    bool empty() const noexcept { return entries_.empty(); }
    std::size_t size() const noexcept { return entries_.size(); }
    BOOST_DNS_DECL void clear() noexcept;

private:
    std::vector<hosts_entry> entries_;
    std::unordered_map<std::string, std::vector<std::size_t>> index_;
};

/** Parses the text of a hosts file.

    Each line is an address followed by one or more names separated by spaces
    or tabs; `#` starts a comment. Lines that do not fit (no names, an
    address that does not parse) are skipped, as glibc skips them. Never fails.
*/
BOOST_DNS_DECL hosts_table parse_hosts(std::string_view text);

} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/impl/hosts.ipp>
#endif

#endif // BOOST_DNS_HOSTS_HPP
