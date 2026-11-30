# Boost.DNS

An asynchronous, cancellable, thread-free DNS stub resolver built on Boost.Asio.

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

The sans-I/O core (milestones **M1** and **M2**):

- wire codec: message encoding and decoding over a non-owning view, name
  compression with a hardened decoder, EDNS0 OPT;
- typed record decoding (A, AAAA, CNAME, NS, PTR, MX, TXT, SRV, SOA, CAA, OPT)
  with RDLENGTH validation; unknown types exposed raw;
- `resolv.conf` and `hosts` parsers matching glibc;
- `core::query` and `core::lookup`: the whole resolution policy (glibc's
  search list, server order and timeouts, TCP retry, EDNS fallback, A and
  AAAA together) as state machines that own no sockets, read no clock and
  start no threads, driven by any event loop;
- the `boost::dns::error` category;
- unit tests, scripted failure scenarios, and libFuzzer targets for the
  decoder, the text parsers and the state machines.

Later milestones add the Asio and Corosio resolvers, platform configuration
readers, a TTL cache and the complete documentation.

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
example/                  examples (from M3)
```

## License

Distributed under the [Boost Software License, Version 1.0](LICENSE_1_0.txt).

## Author

Pavel Radzivilovsky, pavel at teramips dot com.
