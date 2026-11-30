//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// search_candidates: the names glibc's res_search asks for, in order.

#include <boost/dns/lookup.hpp>

#include <boost/core/lightweight_test.hpp>

#include <string>
#include <utility>
#include <vector>

namespace dns = boost::dns;

namespace {

std::string plan(const std::vector<dns::search_candidate>& candidates)
{
    std::string out;
    for (const dns::search_candidate& c : candidates) {
        if (!out.empty()) {
            out += ' ';
        }
        switch (c.kind) {
        case dns::candidate_kind::as_is_only:
            out += "only:";
            break;
        case dns::candidate_kind::as_is_first:
            out += "first:";
            break;
        case dns::candidate_kind::search:
            out += "search:";
            break;
        case dns::candidate_kind::as_is_last:
            out += "last:";
            break;
        }
        out += c.name;
    }
    return out;
}

} // namespace

int main()
{
    dns::config c;
    c.search = {"corp.example", "example.net"};

    // Fewer dots than ndots: the search list, then the name.
    BOOST_TEST_EQ(plan(dns::search_candidates("printer", c)),
                  "search:printer.corp.example search:printer.example.net last:printer");

    // At least ndots dots: the name first.
    BOOST_TEST_EQ(plan(dns::search_candidates("api.internal", c)),
                  "first:api.internal search:api.internal.corp.example "
                  "search:api.internal.example.net");

    c.ndots = 2;
    BOOST_TEST_EQ(plan(dns::search_candidates("api.internal", c)),
                  "search:api.internal.corp.example search:api.internal.example.net "
                  "last:api.internal");
    c.ndots = 0;
    BOOST_TEST_EQ(plan(dns::search_candidates("printer", c)),
                  "first:printer search:printer.corp.example search:printer.example.net");
    c.ndots = 1;

    // A trailing dot, or no search list wanted: the name alone.
    BOOST_TEST_EQ(plan(dns::search_candidates("printer.", c)), "only:printer.");
    BOOST_TEST_EQ(plan(dns::search_candidates("printer", c, false)), "only:printer");

    // An empty search list.
    dns::config bare;
    BOOST_TEST_EQ(plan(dns::search_candidates("printer", bare)), "last:printer");
    BOOST_TEST_EQ(plan(dns::search_candidates("www.example.com", bare)), "first:www.example.com");

    // The root on the list asks the name in its place, and not again at the end.
    dns::config root;
    root.search = {"corp.example", "."};
    BOOST_TEST_EQ(plan(dns::search_candidates("printer", root)),
                  "search:printer.corp.example search:printer");

    // A leading or trailing dot on a suffix is dropped, as glibc drops it.
    dns::config dotted;
    dotted.search = {".corp.example", "example.net."};
    BOOST_TEST_EQ(plan(dns::search_candidates("printer", dotted)),
                  "search:printer.corp.example search:printer.example.net last:printer");

    // A suffix that would make the name too long ends the list, as in glibc;
    // the name itself is still asked last.
    dns::config long_suffix;
    long_suffix.search = {std::string(63, 'a') + "." + std::string(63, 'b') + "." +
                              std::string(63, 'c'),
                          "short.example"};
    const std::string host(63, 'h');
    BOOST_TEST_EQ(plan(dns::search_candidates(host, long_suffix)), "last:" + host);
    std::swap(long_suffix.search[0], long_suffix.search[1]);
    BOOST_TEST_EQ(plan(dns::search_candidates(host, long_suffix)),
                  "search:" + host + ".short.example last:" + host);

    BOOST_TEST(dns::search_candidates("", c).empty());

    return boost::report_errors();
}
