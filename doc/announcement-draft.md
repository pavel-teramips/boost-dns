<!--
A draft for the owner to post to the Boost developers list
(boost@lists.boost.org) asking for informal feedback, before a formal
review is requested. Not part of the documentation site.
-->

**Subject:** [dns] Request for informal feedback: Boost.DNS, a thread-free DNS resolver for Asio and Corosio

Dear Boost community,

I would like your feedback on Boost.DNS, a candidate library I intend to
submit for formal review:

  https://github.com/pavel-teramips/boost-dns

**Why.** Boost has no asynchronous DNS. `asio::ip::tcp::resolver::async_resolve`
runs `getaddrinfo()` on a hidden thread pool, so a lookup cannot be cancelled
until the OS resolver gives up (around 20 seconds with a dead nameserver,
ticket #11964, open since 2016), lookups queue behind a stuck one, and programs
that forbid hidden threads cannot use it. Corosio's resolver, conditionally
accepted this year, has the same structure on POSIX. Christopher Kohlhoff
listed asynchronous DNS under "What's Missing" in the 2005 Asio proposal.

**What.** A DNS stub resolver: it asks the recursive nameservers the platform is
configured with, over UDP and TCP, with glibc's resolution policy (search
list, ndots, server order and per-server timeouts, TCP retry on truncation,
EDNS0 with fallback, A and AAAA together), so a lookup asks what
`getaddrinfo` would ask. No threads, no blocking calls, and every operation
can be cancelled at once.

```cpp
boost::asio::io_context ioc;
boost::dns::resolver r(ioc);   // reads resolv.conf, or the Windows adapters
r.async_lookup("www.boost.org", [](boost::system::error_code ec, boost::dns::lookup_result res) {
    for (auto& a : res.addresses)
        std::cout << a << '\n';
});
ioc.run();
```

**Design.** Three layers:

- a sans-I/O core: the wire codec and `core::query` / `core::lookup`, state
  machines that own no sockets, read no clock and start no threads. A driver
  feeds them events with the current time and performs the actions they
  return. The whole policy is tested with scripted event sequences and fuzzed;
- two drivers on that core: `basic_resolver<Executor>` for Asio (any
  completion token, cancellation slots, per-operation strands) and
  `corosio_resolver` for Corosio (stop tokens);
- platform configuration: `resolv.conf` and `hosts` on POSIX, adapters and
  the registry on Windows, read through a seam so both readers are tested on
  every platform.

Also: `async_query` for any record type with typed decoding (MX, SRV, TXT,
SOA, CAA, ...), an optional TTL cache with RFC 2308 negative caching, and
documentation of the policy as tables.

**Status.** C++17, header-only (optional separate compilation), depends on
Asio, System, Core, Config and Assert. CI covers GCC 9 to 13, Clang 14 and 18,
MSVC 2022 and Apple Clang, with ASan, UBSan, TSan and libFuzzer. It builds in
the superproject with b2 and CMake.

**Out of scope**, deliberately: DNSSEC validation, DNS over TLS/HTTPS, mDNS
and NSS modules. It is a DNS client, not a replacement for the OS resolver,
and the documentation says when to use which.

**Questions I would value answers to:**

1. Is a sans-I/O core with thin drivers the right shape for Boost, or should
   the Asio resolver be the only public face?
2. `lookup_result` is a plain struct of `ip::address`. Would you rather have
   `ip::basic_resolver_results`, for use with `asio::async_connect`?
3. Errors come from one `boost::dns::error` category (`name_not_found`,
   `no_data`, `server_failure`, ...). Is the split between "the name does not
   exist" and "no record of that type" one you want to handle?
4. For Corosio users, is `std::error_code` with the converted category the
   right convention, or should the Corosio driver map to Corosio's errors?
5. Anything you would need before using it in production.

Thank you,
Pavel Radzivilovsky
