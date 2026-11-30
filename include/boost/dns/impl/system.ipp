//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_IMPL_SYSTEM_IPP
#define BOOST_DNS_IMPL_SYSTEM_IPP

#include <boost/dns/hosts.hpp>
#include <boost/dns/resolv_conf.hpp>
#include <boost/dns/system.hpp>

#if defined(_WIN32)
#include <boost/asio/detail/socket_types.hpp>

#include <iphlpapi.h>

#if defined(_MSC_VER)
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "advapi32.lib")
#endif
#endif

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <sstream>
#include <utility>

namespace boost {
namespace dns {

namespace detail {

#if defined(_WIN32)

inline std::wstring widen(const std::string& s)
{
    if (s.empty()) {
        return std::wstring();
    }
    const int n = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(static_cast<std::size_t>(n > 0 ? n : 0), L'\0');
    if (n > 0) {
        ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), &out[0], n);
    }
    return out;
}

inline std::string narrow(const wchar_t* s)
{
    if (s == nullptr || *s == L'\0') {
        return std::string();
    }
    const int n = ::WideCharToMultiByte(CP_UTF8, 0, s, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) {
        return std::string();
    }
    std::string out(static_cast<std::size_t>(n), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, s, -1, &out[0], n, nullptr, nullptr);
    out.resize(static_cast<std::size_t>(n - 1));
    return out;
}

inline boost::asio::ip::address to_address(const SOCKADDR* sa)
{
    if (sa->sa_family == AF_INET) {
        const auto* in = reinterpret_cast<const sockaddr_in*>(sa);
        boost::asio::ip::address_v4::bytes_type bytes;
        std::memcpy(bytes.data(), &in->sin_addr, 4);
        return boost::asio::ip::address_v4(bytes);
    }
    const auto* in6 = reinterpret_cast<const sockaddr_in6*>(sa);
    boost::asio::ip::address_v6::bytes_type bytes;
    std::memcpy(bytes.data(), &in6->sin6_addr, 16);
    return boost::asio::ip::address_v6(bytes, in6->sin6_scope_id);
}

#endif

class native_system_source final : public system_source {
public:
    std::optional<std::string> read_file(const std::string& path) const override
    {
        std::ifstream in(path, std::ios::binary);
        if (!in) {
            return std::nullopt;
        }
        std::ostringstream text;
        text << in.rdbuf();
        return text.str();
    }

    std::optional<std::string> environment(const std::string& name) const override
    {
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996) // getenv: the value is copied at once
#endif
        const char* value = std::getenv(name.c_str());
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
        if (value == nullptr) {
            return std::nullopt;
        }
        return std::string(value);
    }

#if defined(_WIN32)
    std::vector<adapter_info> adapters() const override
    {
        std::vector<adapter_info> out;
        const ULONG flags =
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME;
        ULONG size = 16 * 1024;
        std::vector<unsigned char> buffer;
        ULONG rc = ERROR_BUFFER_OVERFLOW;
        // The list can grow between the two calls; three tries, as Microsoft advises.
        for (int tries = 0; tries < 3 && rc == ERROR_BUFFER_OVERFLOW; ++tries) {
            buffer.resize(size);
            rc = ::GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                        reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()),
                                        &size);
        }
        if (rc != NO_ERROR) {
            return out;
        }
        for (const IP_ADAPTER_ADDRESSES* a = reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buffer.data());
             a != nullptr; a = a->Next) {
            adapter_info info;
            info.up = a->OperStatus == IfOperStatusUp;
            info.ipv4_metric = a->Ipv4Metric;
            info.ipv6_metric = a->Ipv6Metric;
            info.dns_suffix = narrow(a->DnsSuffix);
            for (const IP_ADAPTER_DNS_SERVER_ADDRESS* d = a->FirstDnsServerAddress; d != nullptr;
                 d = d->Next) {
                const SOCKADDR* sa = d->Address.lpSockaddr;
                if (sa != nullptr && (sa->sa_family == AF_INET || sa->sa_family == AF_INET6)) {
                    info.dns_servers.push_back(to_address(sa));
                }
            }
            out.push_back(std::move(info));
        }
        return out;
    }

    std::optional<std::string> registry_string(const std::string& key,
                                               const std::string& name) const override
    {
        const std::wstring wkey = widen(key);
        const std::wstring wname = widen(name);
        DWORD bytes = 0;
        if (::RegGetValueW(HKEY_LOCAL_MACHINE, wkey.c_str(), wname.c_str(), RRF_RT_REG_SZ, nullptr,
                           nullptr, &bytes) != ERROR_SUCCESS) {
            return std::nullopt;
        }
        std::wstring value(bytes / sizeof(wchar_t) + 1, L'\0');
        if (::RegGetValueW(HKEY_LOCAL_MACHINE, wkey.c_str(), wname.c_str(), RRF_RT_REG_SZ, nullptr,
                           &value[0], &bytes) != ERROR_SUCCESS) {
            return std::nullopt;
        }
        return narrow(value.c_str());
    }
#endif
};

// Splits a Windows search list: commas, and whitespace in a Group Policy value.
inline std::vector<std::string> split_search_list(const std::string& text)
{
    std::vector<std::string> out;
    std::string current;
    for (char c : text) {
        if (c == ',' || c == ' ' || c == '\t' || c == ';') {
            if (!current.empty()) {
                out.push_back(current);
                current.clear();
            }
        } else {
            current.push_back(c);
        }
    }
    if (!current.empty()) {
        out.push_back(current);
    }
    return out;
}

inline bool is_windows_placeholder(const boost::asio::ip::address& a)
{
    if (!a.is_v6()) {
        return false;
    }
    const auto b = a.to_v6().to_bytes();
    // fec0:0:0:ffff::1, ::2 and ::3: site-local addresses Windows lists for an
    // IPv6 adapter that has no DNS server configured.
    const unsigned char prefix[] = {0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0};
    return std::equal(std::begin(prefix), std::end(prefix), b.begin()) && b[15] >= 1 && b[15] <= 3;
}

inline void add_unique(std::vector<std::string>& list, const std::string& value)
{
    if (!value.empty() && std::find(list.begin(), list.end(), value) == list.end()) {
        list.push_back(value);
    }
}

} // namespace detail

const system_source& native_source()
{
    static const detail::native_system_source source;
    return source;
}

config posix_config(const system_source& source)
{
    resolv_conf_environment env;
    env.localdomain = source.environment("LOCALDOMAIN");
    env.res_options = source.environment("RES_OPTIONS");
    config c = parse_resolv_conf(source.read_file("/etc/resolv.conf").value_or(std::string()), env);
    if (auto hosts = source.read_file("/etc/hosts")) {
        c.hosts = parse_hosts(*hosts);
    }
    return c;
}

config windows_config(const system_source& source)
{
    config c;
    const std::vector<adapter_info> adapters = source.adapters();

    struct ranked {
        std::uint32_t metric;
        boost::asio::ip::address address;
    };
    std::vector<ranked> servers;
    for (const adapter_info& a : adapters) {
        if (!a.up) {
            continue;
        }
        for (const boost::asio::ip::address& s : a.dns_servers) {
            if (detail::is_windows_placeholder(s)) {
                continue;
            }
            servers.push_back({s.is_v4() ? a.ipv4_metric : a.ipv6_metric, s});
        }
    }
    std::stable_sort(servers.begin(), servers.end(),
                     [](const ranked& x, const ranked& y) { return x.metric < y.metric; });
    for (const ranked& r : servers) {
        endpoint e;
        e.address = r.address;
        if (std::find(c.nameservers.begin(), c.nameservers.end(), e) == c.nameservers.end()) {
            c.nameservers.push_back(e);
        }
    }

    const std::string tcpip = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
    std::optional<std::string> list = source.registry_string(
        "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", "SearchList");
    if (!list.has_value() || list->empty()) {
        list = source.registry_string(tcpip, "SearchList");
    }
    if (list.has_value() && !list->empty()) {
        c.search = detail::split_search_list(*list);
    } else {
        std::optional<std::string> primary = source.registry_string(tcpip, "Domain");
        if (!primary.has_value() || primary->empty()) {
            primary = source.registry_string(tcpip, "DhcpDomain");
        }
        detail::add_unique(c.search, primary.value_or(std::string()));
        std::vector<const adapter_info*> by_metric;
        for (const adapter_info& a : adapters) {
            if (a.up) {
                by_metric.push_back(&a);
            }
        }
        std::stable_sort(by_metric.begin(), by_metric.end(),
                         [](const adapter_info* x, const adapter_info* y) {
                             return std::min(x->ipv4_metric, x->ipv6_metric) <
                                    std::min(y->ipv4_metric, y->ipv6_metric);
                         });
        for (const adapter_info* a : by_metric) {
            detail::add_unique(c.search, a->dns_suffix);
        }
    }

    const std::string root = source.environment("SystemRoot").value_or("C:\\Windows");
    if (auto hosts = source.read_file(root + "\\System32\\drivers\\etc\\hosts")) {
        c.hosts = parse_hosts(*hosts);
    }
    return c;
}

config system_config()
{
#if defined(_WIN32)
    return windows_config(native_source());
#else
    return posix_config(native_source());
#endif
}

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_IMPL_SYSTEM_IPP
