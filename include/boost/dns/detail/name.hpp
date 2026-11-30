//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_DETAIL_NAME_HPP
#define BOOST_DNS_DETAIL_NAME_HPP

#include <boost/dns/detail/config.hpp>
#include <boost/dns/detail/wire.hpp>
#include <boost/dns/error.hpp>
#include <boost/dns/types.hpp>

#include <boost/core/span.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/result.hpp>

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace boost {
namespace dns {
namespace detail {

// Only the first 16384 bytes of a message can be the target of a compression
// pointer (RFC 1035 section 4.1.4: a 14-bit offset).
constexpr std::size_t max_pointer_target = 0x3FFF;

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
                const unsigned v =
                    (static_cast<unsigned>(d0) - '0') * 100u +
                    (static_cast<unsigned>(static_cast<unsigned char>(name[i + 2])) - '0') * 10u +
                    (static_cast<unsigned>(static_cast<unsigned char>(name[i + 3])) - '0');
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

} // namespace detail
} // namespace dns
} // namespace boost

#endif // BOOST_DNS_DETAIL_NAME_HPP
