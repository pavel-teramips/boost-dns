//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_CORE_IMPL_LOOKUP_IPP
#define BOOST_DNS_CORE_IMPL_LOOKUP_IPP

#include <boost/dns/core/lookup.hpp>
#include <boost/dns/detail/address.hpp>
#include <boost/dns/detail/answer.hpp>
#include <boost/dns/error.hpp>
#include <boost/dns/message.hpp>
#include <boost/dns/name.hpp>
#include <boost/dns/rdata.hpp>

#include <boost/asio/error.hpp>

#include <algorithm>
#include <new>
#include <system_error>
#include <utility>

namespace boost {
namespace dns {
namespace core {

namespace detail_lookup {

// How much an error says about the name, most first: between the two
// families of one candidate, the more informative error is the candidate's.
inline int rank(const boost::system::error_code& ec) noexcept
{
    if (ec == error::no_data) {
        return 0;
    }
    if (ec == error::name_not_found) {
        return 1;
    }
    if (ec == error::server_failure) {
        return 2;
    }
    if (ec == error::malformed_reply) {
        return 3;
    }
    if (ec == error::refused) {
        return 4;
    }
    if (ec == error::not_implemented) {
        return 5;
    }
    if (ec == error::format_error) {
        return 6;
    }
    if (ec == error::truncated_tcp_failed) {
        return 7;
    }
    if (ec == error::timeout) {
        return 8;
    }
    return 9;
}

inline void append_unique(std::vector<boost::asio::ip::address>& out,
                          const std::vector<boost::asio::ip::address>& in)
{
    for (const boost::asio::ip::address& a : in) {
        if (std::find(out.begin(), out.end(), a) == out.end()) {
            out.push_back(a);
        }
    }
}

inline std::string without_trailing_dot(std::string name)
{
    if (name.size() > 1 && name.back() == '.') {
        name.pop_back();
    }
    return name;
}

} // namespace detail_lookup

lookup::lookup(const config& c, std::string host, const lookup_options& options, id_generator ids,
               std::size_t first_server, dns::cache* cache)
    : host_(std::move(host))
    , options_(options)
    , ids_(std::move(ids))
    , first_server_(first_server)
    , cache_(cache)
{
    config_.nameservers = c.nameservers;
    config_.search = c.search;
    config_.ndots = c.ndots;
    config_.timeout = c.timeout;
    config_.attempts = c.attempts;
    config_.rotate = c.rotate;
    config_.edns0 = c.edns0;
    config_.udp_payload = c.udp_payload;
    config_.single_request = c.single_request;
    slots_[0].type = rr_type::aaaa;
    slots_[1].type = rr_type::a;
    resolve_locally(c.hosts);
}

bool lookup::wants(const slot& s) const noexcept
{
    switch (options_.family) {
    case address_family::ipv4:
        return s.type == rr_type::a;
    case address_family::ipv6:
        return s.type == rr_type::aaaa;
    case address_family::any:
        break;
    }
    return true;
}

// SPEC section 4, rule 1: an address literal, then the hosts file.
void lookup::resolve_locally(const hosts_table& hosts)
{
    boost::system::error_code ec;
    const boost::asio::ip::address literal = dns::detail::parse_address(host_, ec);
    if (!ec) {
        const bool wanted = options_.family == address_family::any ||
                            (options_.family == address_family::ipv4) == literal.is_v4();
        if (!wanted) {
            local_error_ = error::no_data;
            return;
        }
        local_.emplace();
        local_->addresses.push_back(literal);
        local_->canonical_name = host_;
        local_->source = answer_source::literal;
        return;
    }

    ec = validate_name(host_);
    if (ec || host_.empty()) {
        local_error_ = ec ? ec : boost::system::error_code(error::invalid_name);
        return;
    }

    if (options_.use_hosts) {
        std::vector<boost::asio::ip::address> v6;
        std::vector<boost::asio::ip::address> v4;
        for (const boost::asio::ip::address& a : hosts.find(host_)) {
            (a.is_v6() ? v6 : v4).push_back(a);
        }
        lookup_result r;
        if (options_.family != address_family::ipv4) {
            detail_lookup::append_unique(r.addresses, v6);
        }
        if (options_.family != address_family::ipv6) {
            detail_lookup::append_unique(r.addresses, v4);
        }
        if (!r.addresses.empty()) {
            r.canonical_name = hosts.find_canonical(host_).value_or(host_);
            r.source = answer_source::hosts;
            local_ = std::move(r);
            return;
        }
    }

    candidates_ = search_candidates(host_, config_, options_.use_search);
}

void lookup::start(time_point now)
{
    if (started_) {
        return;
    }
    started_ = true;
    if (local_.has_value()) {
        result_ = std::move(*local_);
        local_.reset();
        finish({});
        return;
    }
    if (local_error_) {
        finish(local_error_);
        return;
    }
    if (config_.nameservers.empty()) {
        finish(error::no_nameservers);
        return;
    }
    begin_candidate(now);
    pump(now);
}

void lookup::begin_candidate(time_point now)
{
    for (slot& s : slots_) {
        if (s.q.has_value()) {
            retired_.push_back(std::move(*s.q));
        }
        s.q.reset();
        s.asked = false;
        s.finished = false;
        s.error.clear();
        s.addresses.clear();
        s.canonical_name.clear();
    }
    // With single-request, glibc asks for A first and AAAA once it is answered.
    const bool both = wants(slots_[0]) && wants(slots_[1]);
    if (both && config_.single_request) {
        start_slot(now, slots_[1]);
        return;
    }
    for (slot& s : slots_) {
        if (wants(s) && !start_slot(now, s)) {
            return;
        }
    }
}

// False when the lookup had to end because no ID could be drawn.
bool lookup::start_slot(time_point now, slot& s)
{
    std::uint16_t id = 0;
    try {
        id = ids_();
    } catch (const std::system_error& e) {
        abort(boost::system::error_code(e.code()));
        return false;
    } catch (const std::bad_alloc&) {
        abort(make_error_code(boost::system::errc::not_enough_memory));
        return false;
    }
    dns::question q;
    q.name = candidates_[candidate_].name;
    q.type = s.type;
    q.class_ = rr_class::in;
    query_settings settings;
    settings.first_server = first_server_;
    settings.channel_tag = ++tag_;
    settings.cache = cache_;
    s.tag = tag_;
    s.asked = true;
    s.q.emplace(config_, std::move(q), id, settings);
    s.q->start(now);
    return true;
}

// Ends the lookup with `ec`, closing whatever its queries have open.
void lookup::abort(boost::system::error_code ec)
{
    for (slot& s : slots_) {
        if (s.q.has_value() && !s.finished) {
            s.q->cancel();
            drain(s);
        }
    }
    finish(ec);
}

void lookup::drain(slot& s)
{
    if (!s.q.has_value()) {
        return;
    }
    while (auto a = s.q->next_action()) {
        if (a->type == action_type::done) {
            s.finished = true;
            collect(s);
        } else {
            actions_.push_back(*a);
        }
    }
}

// The addresses of a finished query: the records of its type at the end of
// the question's CNAME chain (SPEC section 4, rule 6).
void lookup::collect(slot& s)
{
    const query_result& r = s.q->result();
    s.error = r.error;
    if (r.error) {
        return;
    }
    const auto view = message_view::parse(r.message);
    if (view.has_error()) {
        s.error = error::malformed_reply;
        return;
    }
    const dns::question& q = s.q->question();
    const std::string owner = dns::detail::follow_cnames(*view, q);
    for (const record rec : view->answers()) {
        if (rec.type() != s.type || rec.class_() != rr_class::in || !name_equal(rec.name(), owner)) {
            continue;
        }
        boost::asio::ip::address address;
        if (s.type == rr_type::a) {
            const auto v = rec.as<a>();
            if (v.has_error()) {
                s.error = error::malformed_reply;
                s.addresses.clear();
                return;
            }
            address = v->address;
        } else {
            const auto v = rec.as<aaaa>();
            if (v.has_error()) {
                s.error = error::malformed_reply;
                s.addresses.clear();
                return;
            }
            address = v->address;
        }
        if (std::find(s.addresses.begin(), s.addresses.end(), address) == s.addresses.end()) {
            s.addresses.push_back(address);
        }
    }
    if (s.addresses.empty()) {
        s.error = error::no_data;
        return;
    }
    s.canonical_name = detail_lookup::without_trailing_dot(owner);
}

void lookup::pump(time_point now)
{
    while (!done_) {
        for (slot& s : slots_) {
            drain(s);
        }
        if (done_) {
            return;
        }
        for (const slot& s : slots_) {
            if (s.asked && !s.finished) {
                return;
            }
        }
        if (wants(slots_[0]) && !slots_[0].asked) {
            start_slot(now, slots_[0]); // single-request: AAAA after A
            continue;
        }
        end_candidate(now);
    }
}

// SPEC section 4, rule 4, as glibc's res_search.
void lookup::end_candidate(time_point now)
{
    lookup_result r;
    boost::system::error_code ec;
    for (const slot& s : slots_) {
        if (!s.asked) {
            continue;
        }
        if (!s.addresses.empty()) {
            if (r.addresses.empty()) {
                r.canonical_name = s.canonical_name;
            }
            detail_lookup::append_unique(r.addresses, s.addresses);
        } else if (!ec || detail_lookup::rank(s.error) < detail_lookup::rank(ec)) {
            ec = s.error;
        }
    }
    if (!r.addresses.empty()) {
        r.source = answer_source::dns;
        result_ = std::move(r);
        finish({});
        return;
    }

    last_error_ = ec;
    switch (candidates_[candidate_].kind) {
    case candidate_kind::as_is_only:
        finish(ec);
        return;

    case candidate_kind::as_is_first:
        as_is_error_ = ec;
        break;

    case candidate_kind::search:
        if (ec == error::no_data) {
            got_no_data_ = true;
        } else if (ec == error::server_failure) {
            got_server_failure_ = true;
        } else if (ec != error::name_not_found) {
            list_ended_ = true;
        }
        break;

    case candidate_kind::as_is_last:
        break;
    }

    ++candidate_;
    while (candidate_ < candidates_.size() && list_ended_ &&
           candidates_[candidate_].kind == candidate_kind::search) {
        ++candidate_;
    }
    if (candidate_ == candidates_.size()) {
        finish(search_error());
        return;
    }
    begin_candidate(now);
}

boost::system::error_code lookup::search_error() const
{
    if (as_is_error_.has_value()) {
        return *as_is_error_;
    }
    if (got_no_data_) {
        return error::no_data;
    }
    if (got_server_failure_) {
        return error::server_failure;
    }
    return last_error_;
}

void lookup::finish(boost::system::error_code ec)
{
    error_ = ec;
    done_ = true;
    action a;
    a.type = action_type::done;
    actions_.push_back(a);
}

lookup::slot* lookup::slot_for(channel_id channel) noexcept
{
    const std::uint32_t tag = static_cast<std::uint32_t>(channel >> 32);
    for (slot& s : slots_) {
        if (s.q.has_value() && !s.finished && s.tag == tag) {
            return &s;
        }
    }
    return nullptr;
}

void lookup::on_datagram(time_point now, channel_id channel, boost::span<const unsigned char> data,
                         bool cut)
{
    if (done_) {
        return;
    }
    if (slot* s = slot_for(channel)) {
        s->q->on_datagram(now, channel, data, cut);
        pump(now);
    }
}

void lookup::on_stream_data(time_point now, channel_id channel,
                            boost::span<const unsigned char> data)
{
    if (done_) {
        return;
    }
    if (slot* s = slot_for(channel)) {
        s->q->on_stream_data(now, channel, data);
        pump(now);
    }
}

void lookup::on_error(time_point now, channel_id channel, const boost::system::error_code& ec)
{
    if (done_) {
        return;
    }
    if (slot* s = slot_for(channel)) {
        s->q->on_error(now, channel, ec);
        pump(now);
    }
}

void lookup::on_timeout(time_point now)
{
    if (done_ || !started_) {
        return;
    }
    for (slot& s : slots_) {
        if (s.q.has_value() && !s.finished) {
            s.q->on_timeout(now);
        }
    }
    pump(now);
}

void lookup::cancel()
{
    if (done_) {
        return;
    }
    started_ = true;
    abort(boost::asio::error::operation_aborted);
}

std::optional<action> lookup::next_action()
{
    if (actions_.empty()) {
        return std::nullopt;
    }
    action a = actions_.front();
    actions_.pop_front();
    return a;
}

std::optional<time_point> lookup::deadline() const noexcept
{
    std::optional<time_point> earliest;
    for (const slot& s : slots_) {
        if (!s.q.has_value() || s.finished) {
            continue;
        }
        const std::optional<time_point> d = s.q->deadline();
        if (d.has_value() && (!earliest.has_value() || *d < *earliest)) {
            earliest = d;
        }
    }
    return earliest;
}

} // namespace core
} // namespace dns
} // namespace boost

#endif // BOOST_DNS_CORE_IMPL_LOOKUP_IPP
