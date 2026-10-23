//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_IMPL_NAME_IPP
#define BOOST_DNS_IMPL_NAME_IPP

#include <boost/dns/detail/wire.hpp>
#include <boost/dns/name.hpp>
#include <boost/dns/types.hpp>

namespace boost {
namespace dns {
namespace detail {

// A compressed name may chain through at most this many pointers. A pointer
// must land strictly before itself, so any chain ends; the cap bounds the
// work a hostile message can demand per name (one hop per label is the most
// a real encoder produces).
constexpr std::size_t max_name_pointer_hops = 127;

// Parses the presentation form of `name`, calling `on_label(const unsigned char*
// bytes, std::size_t len)` for each label in order. Labels are handed over in a
// scratch buffer that is reused, so the callback must copy what it keeps.
template <class F>
boost::system::error_code parse_presentation_name(std::string_view name, F&& on_label) noexcept
{
    unsigned char label[max_label_length];
    std::size_t label_len = 0;
    std::size_t wire_len = 1; // the root label

    const std::size_t n = name.size();
    if (n == 0 || (n == 1 && name[0] == '.')) {
        return {};
    }

    std::size_t i = 0;
    bool at_label_start = true;
    while (i < n) {
        const unsigned char c = static_cast<unsigned char>(name[i]);
        if (c == '.') {
            if (at_label_start) {
                return error::invalid_name; // empty label: leading dot or ".."
            }
            wire_len += 1 + label_len;
            if (wire_len > max_name_length) {
                return error::name_too_long;
            }
            on_label(label, label_len);
            label_len = 0;
            at_label_start = true;
            ++i;
            // A dot at the very end is the fully-qualified marker.
            continue;
        }
        unsigned char byte = c;
        if (c == '\\') {
            if (i + 1 >= n) {
                return error::invalid_name; // dangling backslash
            }
            const unsigned char d0 = static_cast<unsigned char>(name[i + 1]);
            if (ascii_is_digit(d0)) {
                if (i + 3 >= n || !ascii_is_digit(static_cast<unsigned char>(name[i + 2])) ||
                    !ascii_is_digit(static_cast<unsigned char>(name[i + 3]))) {
                    return error::invalid_name; // \D needs exactly three digits
                }
                const unsigned v = (d0 - '0') * 100u +
                                   (static_cast<unsigned char>(name[i + 2]) - '0') * 10u +
                                   (static_cast<unsigned char>(name[i + 3]) - '0');
                if (v > 255) {
                    return error::invalid_name;
                }
                byte = static_cast<unsigned char>(v);
                i += 4;
            } else {
                byte = d0;
                i += 2;
            }
        } else {
            ++i;
        }
        if (label_len == max_label_length) {
            return error::invalid_name; // label over 63 bytes
        }
        label[label_len++] = byte;
        at_label_start = false;
    }
    if (label_len != 0) {
        wire_len += 1 + label_len;
        if (wire_len > max_name_length) {
            return error::name_too_long;
        }
        on_label(label, label_len);
    }
    return {};
}

// Walks the wire-form name at `offset`, following compression pointers, and
// calls `on_label(const unsigned char* bytes, std::size_t len)` for each label.
// Returns the offset just past the name's first representation.
template <class F>
boost::system::result<std::size_t> walk_wire_name(boost::span<const unsigned char> message,
                                                  std::size_t offset, F&& on_label) noexcept
{
    const unsigned char* const data = message.data();
    const std::size_t size = message.size();
    std::size_t pos = offset;
    std::size_t end = 0;
    bool have_end = false;
    std::size_t wire_len = 0;
    std::size_t hops = 0;

    for (;;) {
        if (pos >= size) {
            return error::malformed_reply;
        }
        const unsigned char len = data[pos];
        if (len == 0) {
            ++wire_len;
            if (wire_len > max_name_length) {
                return error::malformed_reply;
            }
            ++pos;
            return have_end ? end : pos;
        }
        if ((len & 0xC0) == 0xC0) {
            if (pos + 1 >= size) {
                return error::malformed_reply;
            }
            const std::size_t target = (static_cast<std::size_t>(len & 0x3F) << 8) | data[pos + 1];
            if (target >= pos) {
                return error::malformed_reply; // forward or self pointer
            }
            if (++hops > max_name_pointer_hops) {
                return error::malformed_reply;
            }
            if (!have_end) {
                end = pos + 2;
                have_end = true;
            }
            pos = target;
            continue;
        }
        if ((len & 0xC0) != 0) {
            return error::malformed_reply; // label types 0x40 and 0x80 (RFC 6891 retired them)
        }
        if (pos + 1 + len > size) {
            return error::malformed_reply;
        }
        wire_len += 1 + static_cast<std::size_t>(len);
        if (wire_len > max_name_length) {
            return error::malformed_reply;
        }
        on_label(data + pos + 1, static_cast<std::size_t>(len));
        pos += 1 + static_cast<std::size_t>(len);
    }
}

// Appends the presentation form of a label, escaping what would otherwise be
// ambiguous or unprintable.
inline void append_presentation_label(std::string& out, const unsigned char* bytes, std::size_t len)
{
    for (std::size_t i = 0; i < len; ++i) {
        const unsigned char c = bytes[i];
        if (c == '.' || c == '\\') {
            out.push_back('\\');
            out.push_back(static_cast<char>(c));
        } else if (c < 0x21 || c > 0x7E) {
            char buf[4] = {'\\', static_cast<char>('0' + c / 100),
                           static_cast<char>('0' + (c / 10) % 10), static_cast<char>('0' + c % 10)};
            out.append(buf, 4);
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
}

inline void append_wire_label(std::vector<unsigned char>& out, const unsigned char* bytes,
                              std::size_t len)
{
    out.push_back(static_cast<unsigned char>(len));
    out.insert(out.end(), bytes, bytes + len);
}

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
