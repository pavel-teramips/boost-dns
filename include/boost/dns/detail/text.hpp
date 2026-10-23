//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_DETAIL_TEXT_HPP
#define BOOST_DNS_DETAIL_TEXT_HPP

#include <boost/dns/detail/config.hpp>
#include <boost/dns/detail/wire.hpp>

#include <cstddef>
#include <string_view>
#include <vector>

namespace boost {
namespace dns {
namespace detail {

// Small helpers for the configuration-file parsers.

// Calls f(line) for each line of text, without the terminator; CR LF counts as LF.
template <class F>
void for_each_line(std::string_view text, F&& f)
{
    std::size_t pos = 0;
    while (pos <= text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            nl = text.size();
        }
        std::string_view line = text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        if (nl < text.size() || !line.empty()) {
            f(line);
        }
        pos = nl + 1;
    }
}

// Cuts a line at the first character found in `starters`.
inline std::string_view strip_comment(std::string_view line, std::string_view starters) noexcept
{
    const std::size_t pos = line.find_first_of(starters);
    return pos == std::string_view::npos ? line : line.substr(0, pos);
}

// Splits on runs of spaces and tabs (and other ASCII whitespace).
inline std::vector<std::string_view> split_fields(std::string_view line)
{
    std::vector<std::string_view> out;
    std::size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && ascii_is_space(static_cast<unsigned char>(line[i]))) {
            ++i;
        }
        const std::size_t start = i;
        while (i < line.size() && !ascii_is_space(static_cast<unsigned char>(line[i]))) {
            ++i;
        }
        if (i > start) {
            out.push_back(line.substr(start, i - start));
        }
    }
    return out;
}

// atoi-like: an optional sign and leading digits; anything else, or nothing, is 0.
inline long parse_int(std::string_view s) noexcept
{
    std::size_t i = 0;
    bool negative = false;
    if (i < s.size() && (s[i] == '-' || s[i] == '+')) {
        negative = s[i] == '-';
        ++i;
    }
    long v = 0;
    while (i < s.size() && ascii_is_digit(static_cast<unsigned char>(s[i]))) {
        if (v < 100000000L) {
            v = v * 10 + (s[i] - '0');
        }
        ++i;
    }
    return negative ? -v : v;
}

inline bool starts_with(std::string_view s, std::string_view prefix) noexcept
{
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

} // namespace detail
} // namespace dns
} // namespace boost

#endif // BOOST_DNS_DETAIL_TEXT_HPP
