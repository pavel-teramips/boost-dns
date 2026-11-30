//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#include <boost/dns/hosts.hpp>

#include <boost/core/lightweight_test.hpp>

#include <string>
#include <vector>

namespace dns = boost::dns;
namespace ip = boost::asio::ip;

static std::vector<std::string> strings(const std::vector<ip::address>& addresses)
{
    std::vector<std::string> out;
    for (const ip::address& a : addresses) {
        out.push_back(a.to_string());
    }
    return out;
}

int main()
{
    const char* const text = "# The usual beginning\n"
                             "127.0.0.1\tlocalhost localhost.localdomain\n"
                             "::1\t\tlocalhost ip6-localhost  # both families\n"
                             "\n"
                             "192.0.2.10  Server.Example.COM. server\r\n"
                             "192.0.2.11  dup\n"
                             "192.0.2.11  dup\n"
                             "192.0.2.12  dup\n"
                             "bad.address foo\n"
                             "192.0.2.13\n"
                             "192.0.2.14  bad..name good\n"
                             "192.0.2.15  a..b\n"
                             "   192.0.2.16   leading-space\n"
                             "fe80::1%1   linklocal\n"
                             "#192.0.2.17 commented\n"
                             "10.1 shorthand\n"
                             "010.0.0.1 leadingzero\n"
                             "192.0.2.18:80 withport\n"
                             "[::1] bracketed";
    const dns::hosts_table hosts = dns::parse_hosts(text);

    // One entry per usable line.
    BOOST_TEST(!hosts.empty());
    BOOST_TEST_EQ(hosts.size(), 9u);
    BOOST_TEST_EQ(hosts.entries().size(), 9u);
    if (hosts.size() == 9) {
        BOOST_TEST_EQ(hosts.entries()[0].names.size(), 2u);
        BOOST_TEST_EQ(hosts.entries()[0].names[0], "localhost");
        BOOST_TEST_EQ(hosts.entries()[0].names[1], "localhost.localdomain");
        // Names are stored in canonical form.
        BOOST_TEST_EQ(hosts.entries()[2].names[0], "server.example.com");
        BOOST_TEST_EQ(hosts.entries()[2].names[1], "server");
        // An invalid name is dropped, the rest of the line kept.
        BOOST_TEST_EQ(hosts.entries()[6].names.size(), 1u);
        BOOST_TEST_EQ(hosts.entries()[6].names[0], "good");
    }

    // Lookups ignore case and a trailing dot; both families come back in file order.
    BOOST_TEST(strings(hosts.find("localhost")) == std::vector<std::string>({"127.0.0.1", "::1"}));
    BOOST_TEST(strings(hosts.find("LOCALHOST.")) == std::vector<std::string>({"127.0.0.1", "::1"}));
    BOOST_TEST(strings(hosts.find("ip6-localhost")) == std::vector<std::string>({"::1"}));
    BOOST_TEST(strings(hosts.find("server.example.com")) ==
               std::vector<std::string>({"192.0.2.10"}));
    BOOST_TEST(strings(hosts.find("SERVER")) == std::vector<std::string>({"192.0.2.10"}));
    BOOST_TEST(strings(hosts.find("leading-space")) == std::vector<std::string>({"192.0.2.16"}));
    {
        // A scoped link-local address keeps its scope (its text form is platform-specific).
        const std::vector<ip::address> ll = hosts.find("linklocal");
        BOOST_TEST_EQ(ll.size(), 1u);
        if (ll.size() == 1) {
            BOOST_TEST(ll[0].is_v6());
            BOOST_TEST(ll[0].to_v6().is_link_local());
            BOOST_TEST_EQ(ll[0].to_v6().scope_id(), 1u);
        }
    }
    // Only the forms inet_pton(3) accepts are addresses, on every platform.
    BOOST_TEST(hosts.find("shorthand").empty());
    BOOST_TEST(hosts.find("leadingzero").empty());
    BOOST_TEST(hosts.find("withport").empty());
    BOOST_TEST(hosts.find("bracketed").empty());

    // Duplicate addresses collapse; distinct ones are all returned.
    BOOST_TEST(strings(hosts.find("dup")) ==
               std::vector<std::string>({"192.0.2.11", "192.0.2.12"}));
    // Unknown, invalid, commented-out and address-only lines answer nothing.
    BOOST_TEST(hosts.find("foo").empty());
    BOOST_TEST(hosts.find("bad..name").empty());
    BOOST_TEST(hosts.find("a..b").empty());
    BOOST_TEST(hosts.find("commented").empty());
    BOOST_TEST(hosts.find("").empty());
    BOOST_TEST(hosts.find(".").empty());
    BOOST_TEST(hosts.find("192.0.2.13").empty());

    // Reverse lookup gives the canonical name of the first matching line.
    auto name = hosts.find_name(ip::make_address("::1"));
    BOOST_TEST(name.has_value() && *name == "localhost");
    name = hosts.find_name(ip::make_address("192.0.2.11"));
    BOOST_TEST(name.has_value() && *name == "dup");
    BOOST_TEST(!hosts.find_name(ip::make_address("203.0.113.1")).has_value());

    // Manual additions and clearing.
    dns::hosts_table t;
    BOOST_TEST(t.empty());
    dns::hosts_entry e;
    e.address = ip::make_address("10.0.0.1");
    e.names = {"Box.Local.", "box"};
    BOOST_TEST(t.add(e));
    BOOST_TEST_EQ(t.size(), 1u);
    BOOST_TEST_EQ(t.entries()[0].names[0], "box.local");
    BOOST_TEST(strings(t.find("BOX")) == std::vector<std::string>({"10.0.0.1"}));
    dns::hosts_entry none;
    none.address = ip::make_address("10.0.0.2");
    none.names = {"..", "x..y", "."};
    BOOST_TEST(!t.add(none));
    BOOST_TEST_EQ(t.size(), 1u);
    t.clear();
    BOOST_TEST(t.empty());
    BOOST_TEST(t.find("box").empty());

    // Empty and comment-only files.
    BOOST_TEST(dns::parse_hosts("").empty());
    BOOST_TEST(dns::parse_hosts("# nothing\n\n   \n").empty());
    BOOST_TEST_EQ(dns::parse_hosts("1.2.3.4 last-line-without-newline").size(), 1u);

    return boost::report_errors();
}
