//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_SYSTEM_HPP
#define BOOST_DNS_SYSTEM_HPP

#include <boost/dns/config.hpp>
#include <boost/dns/detail/config.hpp>

#include <boost/asio/ip/address.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace boost {
namespace dns {

/// A network adapter, as Windows reports it (`GetAdaptersAddresses`).
struct adapter_info {
    /// Whether the adapter is up (`IfOperStatusUp`).
    bool up = false;

    /// The route metric of its IPv4 servers; lower is preferred.
    std::uint32_t ipv4_metric = 0;

    /// The route metric of its IPv6 servers; lower is preferred.
    std::uint32_t ipv6_metric = 0;

    /// Its DNS servers, in the order configured.
    std::vector<boost::asio::ip::address> dns_servers;

    /// Its connection-specific DNS suffix; empty when none.
    std::string dns_suffix;
};

/** Where the platform's resolver configuration is read from.

    The readers below take their input through this seam, so that a test can
    hand them fixtures on any platform; @ref native_source reads the running
    system.
*/
class system_source {
public:
    virtual ~system_source() = default;

    /// The contents of a file, or nothing when it cannot be read.
    virtual std::optional<std::string> read_file(const std::string& path) const = 0;

    /// An environment variable, or nothing when it is not set.
    virtual std::optional<std::string> environment(const std::string& name) const = 0;

    /// The network adapters (Windows); none elsewhere.
    virtual std::vector<adapter_info> adapters() const { return {}; }

    /// A string value under `HKEY_LOCAL_MACHINE\key` (Windows); nothing elsewhere.
    virtual std::optional<std::string> registry_string(const std::string& key,
                                                       const std::string& name) const
    {
        (void)key;
        (void)name;
        return std::nullopt;
    }
};

/// The source that reads the running system.
BOOST_DNS_DECL const system_source& native_source();

/** The configuration a POSIX system expresses, as glibc reads it:
    `/etc/resolv.conf` with the `LOCALDOMAIN` and `RES_OPTIONS` environment
    variables (see @ref parse_resolv_conf), and `/etc/hosts`. A missing
    `resolv.conf` yields glibc's defaults, `127.0.0.1:53` included.
*/
BOOST_DNS_DECL config posix_config(const system_source& source);

/** The configuration Windows expresses, as its own resolver reads it.

    - Nameservers: those of every adapter that is up, IPv4 servers ordered by
      their adapter's IPv4 metric and IPv6 servers by its IPv6 metric, lowest
      first, each once. The `fec0:0:0:ffff::1` to `::3` placeholders Windows
      reports for an IPv6 adapter without servers are skipped.
    - Search list: the Group Policy list
      (`SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\SearchList`) when
      set; else `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\SearchList`;
      else the primary suffix (`Domain`, or `DhcpDomain`) followed by each
      adapter's connection-specific suffix.
    - Hosts: `%SystemRoot%\System32\drivers\etc\hosts`.
    - Everything else: the defaults of @ref config. With no server found, the
      list stays empty, and queries fail with `error::no_nameservers`.

    Pure: reads only through `source`, so it runs on any platform.
*/
BOOST_DNS_DECL config windows_config(const system_source& source);

/** The resolver configuration of the running system: @ref posix_config on
    POSIX systems, @ref windows_config on Windows.

    This reads a few small files when called, which blocks briefly; it is
    the only call in the library that does. A resolver takes the result by
    value; re-reading is the caller's decision.
*/
BOOST_DNS_DECL config system_config();

} // namespace dns
} // namespace boost

#if defined(BOOST_DNS_HEADER_ONLY)
#include <boost/dns/impl/system.ipp>
#endif

#endif // BOOST_DNS_SYSTEM_HPP
