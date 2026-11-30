# Boost.DNS

An asynchronous, cancellable, thread-free DNS stub resolver for Boost.Asio and
Boost.Corosio.

> **Status:** pre-review, under development. Not yet part of Boost. See
> [SPEC.md](SPEC.md) for the full brief and milestone plan.

## Why

`boost::asio::ip::tcp::resolver::async_resolve` runs `getaddrinfo()` on a
hidden thread pool. It cannot be cancelled, lookups serialise behind a stuck
one, and programs that forbid hidden threads cannot use it at all
([Boost ticket #11964](https://trac.cpp.al/trac10/ticket/11964)). Asynchronous
DNS was listed under *What's Missing* in the 2005 Asio proposal and never
arrived. Boost.DNS is that resolver: a stub resolver speaking RFC 1035 over
UDP and TCP, with glibc-compatible `resolv.conf` semantics, integrated with
Asio completion tokens and per-operation cancellation.

## What is here today

- `resolver`, the Asio I/O object: `async_lookup` (the addresses of a host, as
  `getaddrinfo` gives them) and `async_query` (any record type), with every
  completion token, cancellation that is immediate, and no thread of its own;
- `core::query` and `core::lookup`: the whole resolution policy (glibc's
  search list, server order and timeouts, TCP retry, EDNS fallback, A and
  AAAA together) as state machines that own no sockets, read no clock and
  start no threads, driven by any event loop;
- the system's configuration: `resolv.conf` and `hosts` on POSIX, the network
  adapters and the registry on Windows;
- the wire codec: message encoding and decoding over a non-owning view, a
  hardened name decoder, EDNS0, typed records (A, AAAA, CNAME, NS, PTR, MX,
  TXT, SRV, SOA, CAA, OPT) that check their length;
- unit tests, scripted failure scenarios, in-process nameservers, and
  libFuzzer targets for the decoder, the text parsers and the state machines.

```cpp
boost::asio::io_context ioc;
boost::dns::resolver r(ioc);
r.async_lookup("www.boost.org", [](boost::system::error_code ec, boost::dns::lookup_result res) {
    for (auto& address : res.addresses)
        std::cout << address << '\n';
});
ioc.run();
```

## How it compares

| | Boost.DNS | Asio `ip::tcp::resolver` | Corosio `resolver` | c-ares | glibc `getaddrinfo_a` |
|---|---|---|---|---|---|
| Threads | none | a hidden pool runs `getaddrinfo()` | a hidden pool on POSIX | none | one per request |
| Cancelling a lookup in flight | immediate | completes only when `getaddrinfo()` returns (~20 s with a dead nameserver) | completes at once; a pool thread stays in `getaddrinfo()` | immediate | `gai_cancel` only before it starts |
| Record types | any | addresses | addresses | any | addresses |
| Policy | glibc's stub resolver: search list, `ndots`, server order, timeouts | the OS resolver | the OS resolver | its own, glibc-like | the OS resolver |
| mDNS, NSS modules, split DNS of `systemd-resolved` | no | yes | yes | no | yes |
| Integration | Asio and Corosio I/O objects; a sans-I/O core for any loop | Asio | Corosio | C callbacks, file descriptors | signals or a thread callback |
| Language | C++17, header-only | C++11 | C++20 | C | C, Linux only |

Use the OS resolver when a name must resolve exactly as the rest of the
machine resolves it (`.local` names, VPN split DNS, NSS sources). Use
Boost.DNS when a lookup must never block, must be cancellable at once, or
needs records other than addresses.

## Requirements

- C++17
- Boost 1.81 or later (Boost.Asio, Boost.Core, Boost.System, Boost.Config,
  Boost.Assert)
- Header-only by default; define `BOOST_DNS_SEPARATE_COMPILATION` and compile
  `src/src.cpp` once to build the non-template parts separately.

## Building and testing

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
```

Boost is located with `find_package(Boost CONFIG)`. To build against an
unpacked Boost release archive instead, pass
`-DBOOST_DNS_BOOST_INCLUDE_DIR=/path/to/boost_1_90_0`.

Fuzz targets (clang only). Each also registers a short smoke run with CTest;
`BOOST_DNS_FUZZ_SMOKE_SECONDS` sets its length.

```sh
cmake -S . -B build-fuzz -DCMAKE_CXX_COMPILER=clang++ -DBOOST_DNS_BUILD_FUZZERS=ON
cmake --build build-fuzz
./build-fuzz/fuzz/boost_dns_fuzz_decode -max_total_time=300 build-fuzz/fuzz/corpus-decode fuzz/corpus/decode
./build-fuzz/fuzz/boost_dns_fuzz_config -max_total_time=300 build-fuzz/fuzz/corpus-config fuzz/corpus/config
```

Inside the Boost tree (`libs/dns`), with b2 or CMake:

```sh
./b2 libs/dns/test
cmake -S . -B build -DBOOST_INCLUDE_LIBRARIES=dns -DBUILD_TESTING=ON && cmake --build build --target tests
```

Documentation is AsciiDoc built with Antora; see [doc/README.md](doc/README.md).

## Layout

```
include/boost/dns/        public headers
include/boost/dns/impl/   out-of-line implementations (.ipp)
include/boost/dns/detail/ internals
src/                      single TU for separate compilation
test/unit/                unit tests (boost/core/lightweight_test.hpp)
fuzz/                     libFuzzer targets and seed corpora
doc/                      Antora documentation
.github/workflows/        CI: GCC, Clang, Apple Clang, MSVC; sanitizers; fuzz smoke
example/                  examples
```

## License

Distributed under the [Boost Software License, Version 1.0](LICENSE_1_0.txt).

## Author

Pavel Radzivilovsky, pavel at teramips dot com.
