//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_CORE_IMPL_QUERY_IPP
#define BOOST_DNS_CORE_IMPL_QUERY_IPP

#include <boost/dns/cache.hpp>
#include <boost/dns/core/query.hpp>
#include <boost/dns/detail/answer.hpp>
#include <boost/dns/detail/wire.hpp>
#include <boost/dns/encoder.hpp>
#include <boost/dns/error.hpp>

#include <boost/asio/error.hpp>

#include <algorithm>
#include <utility>

namespace boost {
namespace dns {
namespace core {

namespace detail_query {

// A configured timeout outside these bounds is clamped: zero would never
// wait, and the bound keeps the per-server shift below from overflowing.
constexpr std::chrono::milliseconds min_timeout{1};
constexpr std::chrono::milliseconds max_timeout{24 * 60 * 60 * 1000};

inline std::vector<unsigned char> framed(const std::vector<unsigned char>& message)
{
    std::vector<unsigned char> out;
    out.reserve(message.size() + 2);
    dns::detail::append_u16(out, static_cast<std::uint16_t>(message.size()));
    out.insert(out.end(), message.begin(), message.end());
    return out;
}

} // namespace detail_query

query::query(const config& c, dns::question q, std::uint16_t id, const query_settings& settings)
    : servers_(c.nameservers)
    , state_(c.nameservers.size())
    , timeout_(std::clamp(c.timeout, detail_query::min_timeout, detail_query::max_timeout))
    , attempts_(static_cast<std::size_t>(std::max(c.attempts, 1)))
    , udp_payload_(std::min<std::size_t>(c.udp_payload, max_message_size))
    , edns0_(c.edns0)
    , question_(std::move(q))
    , id_(id)
    , settings_(settings)
{}

void query::start(time_point now)
{
    if (started_) {
        return;
    }
    started_ = true;
    if (settings_.cache != nullptr) {
        if (auto cached = settings_.cache->find(question_, now, cache_flags(false))) {
            result_.from_cache = true;
            finish_message(std::move(*cached));
            return;
        }
    }
    if (servers_.empty()) {
        finish(error::no_nameservers);
        return;
    }

    query_options options;
    options.recursion_desired = settings_.recursion_desired;
    options.checking_disabled = settings_.checking_disabled;
    options.dnssec_ok = settings_.dnssec_ok;
    options.udp_payload = static_cast<std::uint16_t>(udp_payload_);
    options.edns0 = true;
    auto with_opt = encode_query(id_, question_, options);
    if (with_opt.has_error()) {
        finish(with_opt.error());
        return;
    }
    options.edns0 = false;
    options.dnssec_ok = false;
    auto without_opt = encode_query(id_, question_, options);
    if (without_opt.has_error()) {
        finish(without_opt.error());
        return;
    }
    udp_edns_ = std::move(*with_opt);
    udp_plain_ = std::move(*without_opt);
    tcp_edns_ = detail_query::framed(udp_edns_);
    tcp_plain_ = detail_query::framed(udp_plain_);
    if (!edns0_) {
        for (server_state& s : state_) {
            s.plain = true;
        }
    }
    begin_attempt(now);
}

// The flags a reply answers: DO only reaches the server inside OPT, so a
// reply to the query without OPT is not a DNSSEC answer.
query_flags query::cache_flags(bool without_opt) const noexcept
{
    query_flags f;
    f.recursion_desired = settings_.recursion_desired;
    f.checking_disabled = settings_.checking_disabled;
    f.dnssec_ok = settings_.dnssec_ok && edns0_ && !without_opt;
    return f;
}

std::size_t query::current_server() const noexcept
{
    return (settings_.first_server + step_) % servers_.size();
}

// glibc's send_dg: the server at index i waits (timeout << i), divided by
// the number of servers when i > 0, and at least a second. glibc counts in
// whole seconds; a timeout given in whole seconds is truncated the same way.
std::chrono::milliseconds query::attempt_timeout(std::size_t server) const noexcept
{
    const std::uint64_t base = static_cast<std::uint64_t>(timeout_.count());
    const unsigned shift = static_cast<unsigned>(std::min<std::size_t>(server, 16));
    std::uint64_t t = base << shift;
    if (server > 0) {
        t /= servers_.size();
    }
    if (base % 1000 == 0) {
        t -= t % 1000;
    }
    t = std::max(t, std::min<std::uint64_t>(base, 1000));
    return std::chrono::milliseconds(static_cast<std::chrono::milliseconds::rep>(t));
}

channel_id query::new_channel() noexcept
{
    return (static_cast<channel_id>(settings_.channel_tag) << 32) | ++serial_;
}

void query::push(action_type type, channel_id channel)
{
    action a;
    a.type = type;
    a.channel = channel;
    actions_.push_back(a);
}

void query::send(channel_id channel, const std::vector<unsigned char>& bytes)
{
    action a;
    a.type = action_type::send;
    a.channel = channel;
    a.data = boost::span<const unsigned char>(bytes.data(), bytes.size());
    actions_.push_back(a);
}

void query::begin_attempt(time_point now)
{
    const std::size_t s = current_server();
    server_state& st = state_[s];
    if (st.udp == 0) {
        st.udp = new_channel();
        action a;
        a.type = action_type::open_udp;
        a.channel = st.udp;
        a.server = servers_[s];
        actions_.push_back(a);
    }
    send(st.udp, st.plain ? udp_plain_ : udp_edns_);
    tcp_phase_ = false;
    deadline_ = now + attempt_timeout(s);
}

// A truncated reply: the same server, over TCP, with a fresh attempt's time.
void query::begin_tcp(time_point now, std::size_t server)
{
    server_state& st = state_[server];
    st.tcp = new_channel();
    st.stream.clear();
    action a;
    a.type = action_type::open_tcp;
    a.channel = st.tcp;
    a.server = servers_[server];
    actions_.push_back(a);
    send(st.tcp, st.plain ? tcp_plain_ : tcp_edns_);
    tcp_phase_ = true;
    deadline_ = now + attempt_timeout(server);
}

// The server rejected OPT: ask it again without, at once, as the same attempt.
void query::resend_plain(time_point now, std::size_t server)
{
    send(state_[server].udp, udp_plain_);
    deadline_ = now + attempt_timeout(server);
}

void query::advance(time_point now)
{
    tcp_phase_ = false;
    if (++step_ == servers_.size()) {
        step_ = 0;
        if (++pass_ == attempts_) {
            finish(exhausted_error());
            return;
        }
    }
    begin_attempt(now);
}

void query::record_failure(rcode code) noexcept
{
    switch (code) {
    case rcode::servfail:
        failures_ |= saw_server_failure;
        break;
    case rcode::notimp:
        failures_ |= saw_not_implemented;
        break;
    case rcode::formerr:
    case rcode::badvers:
        failures_ |= saw_format_error;
        break;
    default:
        // REFUSED, and any code a query should never get.
        failures_ |= saw_refused;
        break;
    }
}

boost::system::error_code query::exhausted_error() const noexcept
{
    if (failures_ & saw_server_failure) {
        return error::server_failure;
    }
    if (failures_ & saw_refused) {
        return error::refused;
    }
    if (failures_ & saw_not_implemented) {
        return error::not_implemented;
    }
    if (failures_ & saw_format_error) {
        return error::format_error;
    }
    if (failures_ & saw_tcp_failure) {
        return error::truncated_tcp_failed;
    }
    if ((failures_ & saw_timeout) || !io_error_) {
        return error::timeout;
    }
    return io_error_;
}

bool query::waiting_on(std::size_t server, bool tcp) const noexcept
{
    return !done_ && server == current_server() && tcp_phase_ == tcp;
}

void query::tcp_failed(time_point now, std::size_t server)
{
    server_state& st = state_[server];
    if (st.tcp != 0) {
        push(action_type::close, st.tcp);
        st.tcp = 0;
    }
    st.stream.clear();
    failures_ |= saw_tcp_failure;
    if (waiting_on(server, true)) {
        advance(now);
    }
}

void query::handle_reply(time_point now, std::size_t server, boost::span<const unsigned char> data,
                         bool tcp, bool cut)
{
    const dns::detail::reply_check check = dns::detail::check_reply(data, id_, question_, tcp, cut);
    switch (check.kind) {
    case dns::detail::reply_kind::ignore:
        return;

    case dns::detail::reply_kind::malformed:
        // Over UDP anyone can send a datagram with a guessed ID; over TCP the
        // bytes come from the server.
        if (tcp) {
            tcp_failed(now, server);
        }
        return;

    case dns::detail::reply_kind::truncated:
        if (waiting_on(server, false)) {
            begin_tcp(now, server);
        }
        return;

    case dns::detail::reply_kind::final_answer:
        finish_answer(now, server, data, tcp);
        return;

    case dns::detail::reply_kind::failure:
        break;
    }

    server_state& st = state_[server];
    const bool rejected_opt = check.code == rcode::formerr || check.code == rcode::notimp ||
                              check.code == rcode::badvers;
    if (!tcp && rejected_opt && !st.plain) {
        st.plain = true;
        if (waiting_on(server, false)) {
            resend_plain(now, server);
        }
        return;
    }
    record_failure(check.code);
    if (tcp) {
        push(action_type::close, st.tcp);
        st.tcp = 0;
        st.stream.clear();
    }
    if (waiting_on(server, tcp)) {
        advance(now);
    }
}

void query::finish_answer(time_point now, std::size_t server,
                          boost::span<const unsigned char> data, bool tcp)
{
    if (settings_.cache != nullptr) {
        settings_.cache->store(question_, data, now, cache_flags(state_[server].plain));
    }
    result_.server = server;
    result_.tcp = tcp;
    finish_message(std::vector<unsigned char>(data.begin(), data.end()));
}

// A final answer, from a server or the cache: NXDOMAIN, no data, or data.
void query::finish_message(std::vector<unsigned char> message)
{
    result_.message = std::move(message);
    boost::system::error_code ec;
    const auto view = message_view::parse(result_.message);
    if (view->response_code() == rcode::nxdomain) {
        ec = error::name_not_found;
    } else if (!dns::detail::has_data(*view, question_,
                                      dns::detail::follow_cnames(*view, question_))) {
        ec = error::no_data;
    }
    finish(ec);
}

void query::finish(boost::system::error_code ec)
{
    for (server_state& st : state_) {
        if (st.udp != 0) {
            push(action_type::close, st.udp);
            st.udp = 0;
        }
        if (st.tcp != 0) {
            push(action_type::close, st.tcp);
            st.tcp = 0;
        }
        st.stream.clear();
    }
    result_.error = ec;
    deadline_.reset();
    done_ = true;
    push(action_type::done, 0);
}

void query::on_datagram(time_point now, channel_id channel, boost::span<const unsigned char> data,
                        bool cut)
{
    if (done_ || channel == 0) {
        return;
    }
    for (std::size_t s = 0; s < state_.size(); ++s) {
        if (state_[s].udp == channel) {
            handle_reply(now, s, data, false, cut);
            return;
        }
    }
}

void query::on_stream_data(time_point now, channel_id channel,
                           boost::span<const unsigned char> data)
{
    if (done_ || channel == 0) {
        return;
    }
    std::size_t s = 0;
    while (s < state_.size() && state_[s].tcp != channel) {
        ++s;
    }
    if (s == state_.size()) {
        return;
    }
    std::vector<unsigned char>& stream = state_[s].stream;
    stream.insert(stream.end(), data.begin(), data.end());
    // A connection may carry more than one message (RFC 7766 section 6.2.1);
    // replies to anything but this question are skipped.
    while (!done_ && state_[s].tcp == channel && stream.size() >= 2) {
        const std::size_t length = dns::detail::read_u16(stream.data());
        if (length < header_size) {
            tcp_failed(now, s);
            return;
        }
        if (stream.size() < 2 + length) {
            return;
        }
        const std::vector<unsigned char> message(stream.begin() + 2,
                                                 stream.begin() + 2 + static_cast<std::ptrdiff_t>(length));
        stream.erase(stream.begin(), stream.begin() + 2 + static_cast<std::ptrdiff_t>(length));
        handle_reply(now, s, boost::span<const unsigned char>(message.data(), message.size()), true);
    }
}

void query::on_error(time_point now, channel_id channel, const boost::system::error_code& ec)
{
    if (done_ || channel == 0) {
        return;
    }
    for (std::size_t s = 0; s < state_.size(); ++s) {
        server_state& st = state_[s];
        if (st.udp == channel) {
            push(action_type::close, channel);
            st.udp = 0;
            failures_ |= saw_io_error;
            io_error_ = ec;
            if (waiting_on(s, false)) {
                advance(now);
            }
            return;
        }
        if (st.tcp == channel) {
            tcp_failed(now, s);
            return;
        }
    }
}

void query::on_timeout(time_point now)
{
    if (done_ || !deadline_.has_value() || now < *deadline_) {
        return;
    }
    if (tcp_phase_) {
        tcp_failed(now, current_server());
        return;
    }
    failures_ |= saw_timeout;
    advance(now);
}

void query::cancel()
{
    if (done_) {
        return;
    }
    started_ = true;
    finish(boost::asio::error::operation_aborted);
}

std::optional<action> query::next_action()
{
    if (actions_.empty()) {
        return std::nullopt;
    }
    action a = actions_.front();
    actions_.pop_front();
    return a;
}

} // namespace core
} // namespace dns
} // namespace boost

#endif // BOOST_DNS_CORE_IMPL_QUERY_IPP
