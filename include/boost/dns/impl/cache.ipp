//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_IMPL_CACHE_IPP
#define BOOST_DNS_IMPL_CACHE_IPP

#include <boost/dns/cache.hpp>
#include <boost/dns/detail/answer.hpp>
#include <boost/dns/detail/wire.hpp>
#include <boost/dns/name.hpp>
#include <boost/dns/rdata.hpp>

#include <algorithm>

namespace boost {
namespace dns {

namespace detail {

// RFC 2181 section 8: a TTL with the top bit set is to be taken as zero.
inline std::uint32_t effective_ttl(std::uint32_t ttl) noexcept
{
    return ttl > 0x7FFFFFFFu ? 0 : ttl;
}

// How long a reply may be kept, by RFC 2308 for a negative one; nothing
// when it may not be kept at all.
inline std::optional<std::chrono::seconds> cacheable_ttl(const message_view& m, const question& q,
                                                         const cache_options& o)
{
    const rcode rc = m.response_code();
    if (rc != rcode::noerror && rc != rcode::nxdomain) {
        return std::nullopt;
    }
    const bool positive =
        rc == rcode::noerror && has_data(m, q, follow_cnames(m, q));
    std::optional<std::uint32_t> ttl;
    if (positive) {
        for (const record r : m.answers()) {
            const std::uint32_t t = effective_ttl(r.ttl());
            ttl = std::min(ttl.value_or(t), t);
        }
        if (!ttl.has_value()) {
            return std::nullopt;
        }
        return std::min(std::chrono::seconds(*ttl), o.max_ttl);
    }
    for (const record r : m.authority()) {
        if (r.type() != rr_type::soa) {
            continue;
        }
        const auto s = r.as<soa>();
        if (s.has_error()) {
            return std::nullopt;
        }
        ttl = std::min(effective_ttl(r.ttl()), effective_ttl(s->minimum));
        break;
    }
    if (!ttl.has_value()) {
        return std::nullopt;
    }
    return std::min(std::chrono::seconds(*ttl), o.max_negative_ttl);
}

// Lowers every TTL in `reply` (except the OPT record's, which holds flags)
// by `age` seconds, not below zero.
inline void age_ttls(std::vector<unsigned char>& reply, std::uint32_t age)
{
    const auto view = message_view::parse(reply);
    if (view.has_error()) {
        return;
    }
    std::vector<std::size_t> ttl_offsets;
    for (section s : {section::answer, section::authority, section::additional}) {
        for (const record r : view->records(s)) {
            if (r.type() != rr_type::opt) {
                ttl_offsets.push_back(r.rdata_offset() - 6);
            }
        }
    }
    for (std::size_t at : ttl_offsets) {
        const std::uint32_t ttl = read_u32(reply.data() + at);
        write_u32(reply.data() + at, ttl > age ? ttl - age : 0);
    }
}

} // namespace detail

std::optional<std::string> cache::key_of(const question& q, const query_flags& flags)
{
    auto name = canonical_name(q.name);
    if (name.has_error()) {
        return std::nullopt;
    }
    return *name + '/' + std::to_string(static_cast<unsigned>(q.type)) + '/' +
           std::to_string(static_cast<unsigned>(q.class_)) + '/' +
           (flags.recursion_desired ? "rd" : "-") + (flags.checking_disabled ? "cd" : "-") +
           (flags.dnssec_ok ? "do" : "-");
}

std::optional<std::vector<unsigned char>> cache::find(const question& q, core::time_point now,
                                                      const query_flags& flags)
{
    const auto key = key_of(q, flags);
    if (!key.has_value()) {
        return std::nullopt;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = index_.find(*key);
    if (it == index_.end()) {
        return std::nullopt;
    }
    if (now >= it->second->expires) {
        entries_.erase(it->second);
        index_.erase(it);
        return std::nullopt;
    }
    entries_.splice(entries_.begin(), entries_, it->second);
    std::vector<unsigned char> reply = it->second->reply;
    const auto age = std::chrono::duration_cast<std::chrono::seconds>(now - it->second->stored);
    detail::age_ttls(reply, static_cast<std::uint32_t>(std::max<std::chrono::seconds::rep>(age.count(), 0)));
    return reply;
}

void cache::store(const question& q, boost::span<const unsigned char> reply, core::time_point now,
                  const query_flags& flags)
{
    if (options_.max_entries == 0) {
        return;
    }
    const auto key = key_of(q, flags);
    const auto view = message_view::parse(reply);
    if (!key.has_value() || view.has_error()) {
        return;
    }
    const auto ttl = detail::cacheable_ttl(*view, q, options_);
    if (!ttl.has_value() || ttl->count() <= 0) {
        return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = index_.find(*key);
    if (it != index_.end()) {
        entries_.erase(it->second);
        index_.erase(it);
    }
    while (entries_.size() >= options_.max_entries) {
        index_.erase(entries_.back().key);
        entries_.pop_back();
    }
    entry e;
    e.key = *key;
    e.reply.assign(reply.begin(), reply.end());
    e.stored = now;
    e.expires = now + *ttl;
    entries_.push_front(std::move(e));
    index_[*key] = entries_.begin();
}

void cache::clear()
{
    std::lock_guard<std::mutex> lock(mutex_);
    entries_.clear();
    index_.clear();
}

std::size_t cache::size() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return entries_.size();
}

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_IMPL_CACHE_IPP
