//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

// The platform readers, fed fixtures through the system_source seam.

#include <boost/dns/system.hpp>

#include <boost/asio/ip/address.hpp>
#include <boost/core/lightweight_test.hpp>

#include <map>
#include <string>
#include <vector>

namespace dns = boost::dns;

namespace {

class fixture_source : public dns::system_source {
public:
    std::map<std::string, std::string> files;
    std::map<std::string, std::string> env;
    std::map<std::string, std::string> registry; // "key|name" to value
    std::vector<dns::adapter_info> adapter_list;

    std::vector<dns::adapter_info> adapters() const override { return adapter_list; }

    std::optional<std::string> registry_string(const std::string& key,
                                               const std::string& name) const override
    {
        auto it = registry.find(key + "|" + name);
        return it == registry.end() ? std::nullopt : std::optional<std::string>(it->second);
    }

    std::optional<std::string> read_file(const std::string& path) const override
    {
        auto it = files.find(path);
        return it == files.end() ? std::nullopt : std::optional<std::string>(it->second);
    }

    std::optional<std::string> environment(const std::string& name) const override
    {
        auto it = env.find(name);
        return it == env.end() ? std::nullopt : std::optional<std::string>(it->second);
    }
};

void test_posix()
{
    fixture_source s;
    s.files["/etc/resolv.conf"] = "nameserver 192.0.2.53\nsearch corp.example\noptions ndots:2\n";
    s.files["/etc/hosts"] = "192.0.2.10 printer\n";
    dns::config c = dns::posix_config(s);
    BOOST_TEST_EQ(c.nameservers.size(), 1u);
    BOOST_TEST_EQ(dns::to_string(c.nameservers[0]), "192.0.2.53:53");
    BOOST_TEST(c.search == std::vector<std::string>({"corp.example"}));
    BOOST_TEST_EQ(c.ndots, 2);
    BOOST_TEST_EQ(c.hosts.find("printer").size(), 1u);

    // The environment overrides the file, as glibc's does.
    s.env["LOCALDOMAIN"] = "a.example b.example";
    s.env["RES_OPTIONS"] = "ndots:3 attempts:4";
    c = dns::posix_config(s);
    BOOST_TEST(c.search == std::vector<std::string>({"a.example", "b.example"}));
    BOOST_TEST_EQ(c.ndots, 3);
    BOOST_TEST_EQ(c.attempts, 4);

    // Nothing to read: glibc's defaults, the local server included.
    fixture_source empty;
    c = dns::posix_config(empty);
    BOOST_TEST_EQ(c.nameservers.size(), 1u);
    BOOST_TEST_EQ(dns::to_string(c.nameservers[0]), "127.0.0.1:53");
    BOOST_TEST(c.hosts.empty());
}

dns::adapter_info adapter(bool up, std::uint32_t metric, std::vector<const char*> servers,
                         const char* suffix)
{
    dns::adapter_info a;
    a.up = up;
    a.ipv4_metric = metric;
    a.ipv6_metric = metric + 100;
    for (const char* s : servers) {
        a.dns_servers.push_back(boost::asio::ip::make_address(s));
    }
    a.dns_suffix = suffix;
    return a;
}

std::vector<std::string> servers(const dns::config& c)
{
    std::vector<std::string> out;
    for (const dns::endpoint& e : c.nameservers) {
        out.push_back(dns::to_string(e));
    }
    return out;
}

void test_windows()
{
    const std::string tcpip = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
    const std::string policy = "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient";
    fixture_source s;
    s.adapter_list = {
        adapter(true, 25, {"10.0.0.1", "2001:db8::53"}, "corp.example"),
        adapter(true, 5, {"192.168.1.1", "fec0:0:0:ffff::1", "10.0.0.1"}, "home.example"),
        adapter(false, 1, {"10.9.9.9"}, "down.example"),
    };
    s.env["SystemRoot"] = "D:\\Win";
    s.files["D:\\Win\\System32\\drivers\\etc\\hosts"] = "192.0.2.7 intranet\n";

    // Servers by metric, IPv6 by its own metric, each once, placeholders and
    // adapters that are down left out.
    dns::config c = dns::windows_config(s);
    BOOST_TEST(servers(c) ==
               std::vector<std::string>({"192.168.1.1:53", "10.0.0.1:53", "[2001:db8::53]:53"}));
    // No search list configured: the adapters' suffixes, by metric.
    BOOST_TEST(c.search == std::vector<std::string>({"home.example", "corp.example"}));
    BOOST_TEST_EQ(c.hosts.find("intranet").size(), 1u);

    // The primary suffix comes first.
    s.registry[tcpip + "|Domain"] = "ad.example";
    c = dns::windows_config(s);
    BOOST_TEST(c.search ==
               std::vector<std::string>({"ad.example", "home.example", "corp.example"}));

    // A configured search list replaces them, and Group Policy replaces that.
    s.registry[tcpip + "|SearchList"] = "a.example,b.example";
    c = dns::windows_config(s);
    BOOST_TEST(c.search == std::vector<std::string>({"a.example", "b.example"}));
    s.registry[policy + "|SearchList"] = "p.example q.example";
    c = dns::windows_config(s);
    BOOST_TEST(c.search == std::vector<std::string>({"p.example", "q.example"}));

    // Nothing at all: no servers, which queries report as such.
    fixture_source empty;
    c = dns::windows_config(empty);
    BOOST_TEST(c.nameservers.empty());
    BOOST_TEST(c.search.empty());
}

} // namespace

int main()
{
    test_posix();
    test_windows();
    // The running system's configuration can always be read, whatever it holds.
    (void)dns::system_config();
    return boost::report_errors();
}
