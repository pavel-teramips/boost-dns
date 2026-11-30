//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_IMPL_HOSTS_IPP
#define BOOST_DNS_IMPL_HOSTS_IPP

#include <boost/dns/detail/address.hpp>
#include <boost/dns/detail/text.hpp>
#include <boost/dns/hosts.hpp>
#include <boost/dns/name.hpp>

#include <boost/system/error_code.hpp>

#include <algorithm>

namespace boost {
namespace dns {

bool hosts_table::add(hosts_entry entry)
{
    std::vector<std::string> names;
    names.reserve(entry.names.size());
    for (const std::string& n : entry.names) {
        auto canonical = canonical_name(n);
        if (canonical.has_value() && *canonical != ".") {
            names.push_back(std::move(*canonical));
        }
    }
    if (names.empty()) {
        return false;
    }
    entry.names = std::move(names);
    const std::size_t index = entries_.size();
    for (const std::string& n : entry.names) {
        index_[n].push_back(index);
    }
    entries_.push_back(std::move(entry));
    return true;
}

std::vector<boost::asio::ip::address> hosts_table::find(std::string_view name) const
{
    std::vector<boost::asio::ip::address> out;
    auto canonical = canonical_name(name);
    if (canonical.has_error()) {
        return out;
    }
    auto it = index_.find(*canonical);
    if (it == index_.end()) {
        return out;
    }
    for (std::size_t i : it->second) {
        const boost::asio::ip::address& a = entries_[i].address;
        if (std::find(out.begin(), out.end(), a) == out.end()) {
            out.push_back(a);
        }
    }
    return out;
}

std::optional<std::string> hosts_table::find_canonical(std::string_view name) const
{
    auto canonical = canonical_name(name);
    if (canonical.has_error()) {
        return std::nullopt;
    }
    auto it = index_.find(*canonical);
    if (it == index_.end() || it->second.empty()) {
        return std::nullopt;
    }
    return entries_[it->second.front()].names.front();
}

std::optional<std::string> hosts_table::find_name(const boost::asio::ip::address& address) const
{
    for (const hosts_entry& e : entries_) {
        if (e.address == address) {
            return e.names.front();
        }
    }
    return std::nullopt;
}

void hosts_table::clear() noexcept
{
    entries_.clear();
    index_.clear();
}

hosts_table parse_hosts(std::string_view text)
{
    hosts_table table;
    detail::for_each_line(text, [&table](std::string_view line) {
        line = detail::strip_comment(line, "#");
        std::vector<std::string_view> tokens = detail::split_fields(line);
        if (tokens.size() < 2) {
            return;
        }
        boost::system::error_code ec;
        const boost::asio::ip::address address = detail::parse_address(tokens[0], ec);
        if (ec) {
            return;
        }
        hosts_entry entry;
        entry.address = address;
        for (std::size_t i = 1; i < tokens.size(); ++i) {
            entry.names.emplace_back(tokens[i]);
        }
        table.add(std::move(entry));
    });
    return table;
}

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_IMPL_HOSTS_IPP
