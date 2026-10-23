//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_IMPL_NAME_IPP
#define BOOST_DNS_IMPL_NAME_IPP

#include <boost/dns/detail/name.hpp>
#include <boost/dns/detail/wire.hpp>
#include <boost/dns/name.hpp>
#include <boost/dns/types.hpp>

namespace boost {
namespace dns {
namespace detail {

// Lowercased wire form, for comparisons and canonicalisation.
inline boost::system::error_code lowercase_wire_name(std::string_view name,
                                                     std::vector<unsigned char>& out)
{
    const boost::system::error_code ec =
        parse_presentation_name(name, [&out](const unsigned char* bytes, std::size_t len) {
            out.push_back(static_cast<unsigned char>(len));
            for (std::size_t i = 0; i < len; ++i) {
                out.push_back(ascii_lower(bytes[i]));
            }
        });
    if (!ec) {
        out.push_back(0);
    }
    return ec;
}

} // namespace detail

boost::system::error_code encode_name(std::string_view name, std::vector<unsigned char>& out)
{
    const std::size_t mark = out.size();
    const boost::system::error_code ec =
        detail::parse_presentation_name(name, [&out](const unsigned char* bytes, std::size_t len) {
            detail::append_wire_label(out, bytes, len);
        });
    if (ec) {
        out.resize(mark);
        return ec;
    }
    out.push_back(0);
    return {};
}

boost::system::error_code validate_name(std::string_view name) noexcept
{
    return detail::parse_presentation_name(name, [](const unsigned char*, std::size_t) {});
}

boost::system::result<std::size_t> decode_name(boost::span<const unsigned char> message,
                                               std::size_t offset, std::string& out)
{
    const std::size_t mark = out.size();
    bool first = true;
    auto r = detail::walk_wire_name(message, offset,
                                    [&out, &first](const unsigned char* bytes, std::size_t len) {
                                        if (!first) {
                                            out.push_back('.');
                                        }
                                        first = false;
                                        detail::append_presentation_label(out, bytes, len);
                                    });
    if (r.has_error()) {
        out.resize(mark);
        return r.error();
    }
    if (first) {
        out.push_back('.'); // the root
    }
    return r;
}

boost::system::result<std::size_t> skip_name(boost::span<const unsigned char> message,
                                             std::size_t offset) noexcept
{
    return detail::walk_wire_name(message, offset, [](const unsigned char*, std::size_t) {});
}

bool name_equal(std::string_view a, std::string_view b) noexcept
{
    // Comparing wire forms resolves escapes and trailing dots uniformly.
    unsigned char wa[max_name_length];
    unsigned char wb[max_name_length];
    std::size_t na = 0;
    std::size_t nb = 0;
    auto fill = [](unsigned char* w, std::size_t& n) {
        return [w, &n](const unsigned char* bytes, std::size_t len) {
            w[n++] = static_cast<unsigned char>(len);
            for (std::size_t i = 0; i < len; ++i) {
                w[n++] = detail::ascii_lower(bytes[i]);
            }
        };
    };
    if (detail::parse_presentation_name(a, fill(wa, na)) ||
        detail::parse_presentation_name(b, fill(wb, nb))) {
        return false;
    }
    if (na != nb) {
        return false;
    }
    for (std::size_t i = 0; i < na; ++i) {
        if (wa[i] != wb[i]) {
            return false;
        }
    }
    return true;
}

boost::system::result<std::string> canonical_name(std::string_view name)
{
    std::vector<unsigned char> wire;
    wire.reserve(name.size() + 2);
    if (const boost::system::error_code ec = detail::lowercase_wire_name(name, wire)) {
        return ec;
    }
    std::string out;
    out.reserve(name.size());
    auto r = decode_name(wire, 0, out);
    if (r.has_error()) {
        return r.error();
    }
    return out;
}

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_IMPL_NAME_IPP
