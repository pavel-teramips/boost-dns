//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_IMPL_LOOKUP_IPP
#define BOOST_DNS_IMPL_LOOKUP_IPP

#include <boost/dns/lookup.hpp>
#include <boost/dns/name.hpp>

#include <algorithm>

namespace boost {
namespace dns {

std::vector<search_candidate> search_candidates(std::string_view host, const config& c,
                                                bool use_search)
{
    std::vector<search_candidate> out;
    if (host.empty()) {
        return out;
    }
    if (!use_search || host.back() == '.') {
        out.push_back({std::string(host), candidate_kind::as_is_only});
        return out;
    }

    const auto dots = std::count(host.begin(), host.end(), '.');
    const bool as_is_first = dots >= c.ndots;
    if (as_is_first) {
        out.push_back({std::string(host), candidate_kind::as_is_first});
    }

    bool root_on_list = false;
    for (std::string_view suffix : c.search) {
        // glibc skips one leading dot, so "." and "" both name the root.
        if (!suffix.empty() && suffix.front() == '.') {
            suffix.remove_prefix(1);
        }
        if (!suffix.empty() && suffix.back() == '.') {
            suffix.remove_suffix(1);
        }
        if (suffix.empty()) {
            root_on_list = true;
            out.push_back({std::string(host), candidate_kind::search});
            continue;
        }
        std::string name(host);
        name += '.';
        name += suffix;
        // glibc's querydomain fails such a name with NO_RECOVERY, which
        // ends the search list.
        if (validate_name(name)) {
            break;
        }
        out.push_back({std::move(name), candidate_kind::search});
    }

    if (!as_is_first && !root_on_list) {
        out.push_back({std::string(host), candidate_kind::as_is_last});
    }
    return out;
}

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_IMPL_LOOKUP_IPP
