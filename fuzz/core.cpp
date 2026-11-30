//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// Fuzz target for the sans-I/O state machines, core::query and core::lookup.
// The input is a script of events: raw datagrams, replies built from a
// question the core sent with fuzzed flags, counts and records, TCP bytes,
// socket errors, time passing and cancellation. After every step the rules a
// driver relies on are checked: a channel is opened once and used only while
// open, nothing follows `done`, an unfinished core always has a deadline,
// and a finished one has closed everything. At the end, time alone must
// bring any core to an end.

#include <boost/dns/cache.hpp>
#include <boost/dns/core/lookup.hpp>
#include <boost/dns/core/query.hpp>
#include <boost/dns/detail/wire.hpp>
#include <boost/dns/message.hpp>
#include <boost/dns/name.hpp>

#include <boost/asio/error.hpp>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include <vector>

namespace dns = boost::dns;
namespace core = boost::dns::core;

#define FUZZ_CHECK(cond)                                                                           \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::fprintf(stderr, "%s:%d: invariant failed: %s\n", __FILE__, __LINE__, #cond);      \
            std::abort();                                                                          \
        }                                                                                          \
    } while (false)

namespace {

struct reader {
    const std::uint8_t* p;
    std::size_t n;

    bool empty() const { return n == 0; }

    std::uint8_t byte()
    {
        if (n == 0) {
            return 0;
        }
        --n;
        return *p++;
    }

    std::vector<unsigned char> take(std::size_t max)
    {
        const std::size_t k = std::min(max, n);
        std::vector<unsigned char> out(p, p + k);
        p += k;
        n -= k;
        return out;
    }
};

struct channel {
    bool tcp = false;
    bool open = true;
};

struct sent {
    core::channel_id channel = 0;
    bool tcp = false;
    std::vector<unsigned char> message;
};

template <class Core>
struct harness {
    Core& c;
    std::map<core::channel_id, channel> channels;
    std::vector<sent> sends;
    bool done = false;

    void drain()
    {
        while (auto a = c.next_action()) {
            FUZZ_CHECK(!done);
            switch (a->type) {
            case core::action_type::open_udp:
            case core::action_type::open_tcp: {
                FUZZ_CHECK(a->channel != 0);
                FUZZ_CHECK(channels.count(a->channel) == 0);
                channel ch;
                ch.tcp = a->type == core::action_type::open_tcp;
                channels[a->channel] = ch;
                break;
            }
            case core::action_type::send: {
                auto it = channels.find(a->channel);
                FUZZ_CHECK(it != channels.end() && it->second.open);
                sent s;
                s.channel = a->channel;
                s.tcp = it->second.tcp;
                s.message.assign(a->data.begin(), a->data.end());
                if (s.tcp) {
                    FUZZ_CHECK(s.message.size() >= 2);
                    FUZZ_CHECK(dns::detail::read_u16(s.message.data()) + 2u == s.message.size());
                    s.message.erase(s.message.begin(), s.message.begin() + 2);
                }
                FUZZ_CHECK(dns::message_view::parse(s.message).has_value());
                sends.push_back(std::move(s));
                if (sends.size() > 16) {
                    sends.erase(sends.begin());
                }
                break;
            }
            case core::action_type::close: {
                auto it = channels.find(a->channel);
                FUZZ_CHECK(it != channels.end() && it->second.open);
                it->second.open = false;
                break;
            }
            case core::action_type::done:
                done = true;
                break;
            }
        }
        FUZZ_CHECK(done == c.done());
        if (done) {
            FUZZ_CHECK(!c.deadline().has_value());
            for (const auto& ch : channels) {
                FUZZ_CHECK(!ch.second.open);
            }
        } else {
            FUZZ_CHECK(c.deadline().has_value());
        }
    }

    core::channel_id pick(reader& r, bool want_tcp) const
    {
        std::vector<core::channel_id> ids;
        for (const auto& ch : channels) {
            if (ch.second.tcp == want_tcp) {
                ids.push_back(ch.first);
            }
        }
        if (ids.empty()) {
            return 1;
        }
        return ids[r.byte() % ids.size()];
    }
};

// A reply to a question the core sent: its header and question, with fuzzed
// flags and section counts, and fuzzed bytes after the question.
std::vector<unsigned char> crafted_reply(const sent& s, reader& r)
{
    std::vector<unsigned char> out = s.message;
    auto after = dns::skip_name(out, dns::header_size);
    if (after.has_error()) {
        return out;
    }
    out.resize(*after + 4);
    const std::uint8_t flags = r.byte();
    out[2] = static_cast<unsigned char>(0x80 | (flags & 0x03) << 1 | (out[2] & 0x01)); // QR, TC, AA, RD
    out[3] = static_cast<unsigned char>(0x80 | (r.byte() & 0x0F));                      // RA, rcode
    out[6] = 0;
    out[7] = static_cast<unsigned char>(r.byte() % 8);
    out[8] = 0;
    out[9] = static_cast<unsigned char>(r.byte() % 3);
    out[10] = 0;
    out[11] = static_cast<unsigned char>(r.byte() % 3);
    const std::vector<unsigned char> tail = r.take(r.byte());
    out.insert(out.end(), tail.begin(), tail.end());
    return out;
}

template <class Core>
void run(Core& c, reader& r)
{
    harness<Core> h{c, {}, {}, false};
    core::time_point now{};
    c.start(now);
    h.drain();

    while (!r.empty() && !h.done) {
        switch (r.byte() % 8) {
        case 0: {
            const core::channel_id id = h.pick(r, false);
            const bool cut = (r.byte() & 1) != 0;
            const std::vector<unsigned char> data = r.take(r.byte() * 4u);
            c.on_datagram(now, id, data, cut);
            break;
        }
        case 1:
        case 2: {
            if (h.sends.empty()) {
                break;
            }
            const sent& s = h.sends[r.byte() % h.sends.size()];
            std::vector<unsigned char> data = crafted_reply(s, r);
            if (s.tcp) {
                std::vector<unsigned char> framed;
                dns::detail::append_u16(framed, static_cast<std::uint16_t>(data.size()));
                framed.insert(framed.end(), data.begin(), data.end());
                c.on_stream_data(now, s.channel, framed);
            } else {
                c.on_datagram(now, s.channel, data, (r.byte() & 1) != 0);
            }
            break;
        }
        case 3: {
            const core::channel_id id = h.pick(r, true);
            const std::vector<unsigned char> data = r.take(r.byte());
            c.on_stream_data(now, id, data);
            break;
        }
        case 4: {
            const core::channel_id id = h.pick(r, (r.byte() & 1) != 0);
            c.on_error(now, id, boost::asio::error::connection_refused);
            break;
        }
        case 5:
            now += std::chrono::milliseconds(r.byte() * 100);
            c.on_timeout(now);
            break;
        case 6:
            if (c.deadline().has_value()) {
                now = *c.deadline();
                c.on_timeout(now);
            }
            break;
        case 7:
            if (r.byte() == 0xFF) {
                c.cancel();
            }
            break;
        }
        h.drain();
    }

    // Time alone ends every query and every lookup.
    for (int i = 0; i < 10000 && !h.done; ++i) {
        FUZZ_CHECK(c.deadline().has_value());
        FUZZ_CHECK(*c.deadline() >= now);
        now = *c.deadline();
        c.on_timeout(now);
        h.drain();
    }
    FUZZ_CHECK(h.done);
}

dns::config make_config(reader& r)
{
    const std::uint8_t bits = r.byte();
    dns::config c;
    const int servers = 1 + bits % 3;
    for (int i = 0; i < servers; ++i) {
        dns::endpoint e;
        e.address = boost::asio::ip::make_address_v4(0xC0000201u + static_cast<unsigned>(i));
        c.nameservers.push_back(e);
    }
    c.attempts = 1 + (bits >> 2) % 2;
    c.edns0 = (bits & 0x10) != 0;
    c.single_request = (bits & 0x20) != 0;
    c.ndots = (bits >> 6) % 3;
    if (r.byte() & 1) {
        c.search = {"corp.example", "."};
    }
    return c;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    reader r{data, size};
    const std::uint8_t mode = r.byte();
    dns::config c = make_config(r);
    // Half the inputs run with a cache, then ask again from it: every reply
    // the fuzzer makes the core accept is stored, aged and served back.
    dns::cache cache;
    const bool cached = (mode & 4) != 0;

    if (mode & 1) {
        dns::question q;
        q.name = "www.example.com";
        q.type = (mode & 2) ? dns::rr_type::aaaa : dns::rr_type::a;
        core::query_settings settings;
        settings.first_server = mode >> 4;
        settings.cache = cached ? &cache : nullptr;
        core::query query(c, q, static_cast<std::uint16_t>(mode * 257u), settings);
        run(query, r);
        if (!query.result().error) {
            FUZZ_CHECK(dns::message_view::parse(query.result().message).has_value());
        }
        if (cached) {
            core::query again(c, q, 1, settings);
            again.start(core::time_point{} + std::chrono::seconds(r.byte()));
            if (again.result().from_cache) {
                FUZZ_CHECK(again.done());
                FUZZ_CHECK(dns::message_view::parse(again.result().message).has_value());
            }
        }
    } else {
        dns::lookup_options o;
        o.family = static_cast<dns::address_family>((mode >> 1) % 3);
        std::uint16_t next = static_cast<std::uint16_t>(mode);
        core::lookup lookup(c, (mode & 8) ? "printer" : "www.example.com", o,
                            [&next] { return next++; }, 0, cached ? &cache : nullptr);
        run(lookup, r);
        if (!lookup.error()) {
            FUZZ_CHECK(!lookup.result().addresses.empty());
        }
    }
    return 0;
}
