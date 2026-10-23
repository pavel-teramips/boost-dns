# Boost.DNS — specification and brief

Status: draft, 2026-10-23. Working name `dns`; namespace `boost::dns`; macro prefix `BOOST_DNS_`.
Owner (named maintainer on the Boost mailing list): Pavel Radzivilovsky <pavel@teramips.com>.
License: Boost Software License 1.0 (mandatory for Boost). Repository: https://github.com/pavel-teramips/boost-dns (standalone), Boost superproject layout from day one; renamed to `boostorg/dns` if accepted.

This document is the whole brief for whoever builds the library. Nothing outside it is assumed. It is independent of any other project's needs or coding conventions: **Boost's conventions apply, nobody else's.**

## 1. Why this library

Boost has no asynchronous DNS. `boost::asio::ip::tcp::resolver::async_resolve` is `getaddrinfo()` run on a worker thread pool (`boost/asio/detail/impl/resolver_service_base.ipp`, `resolver_thread_pool`, verified in Boost 1.90). That has three consequences users hit in practice:

- it cannot be cancelled: the thread sits in `getaddrinfo()` until the OS resolver gives up, ~20 s with a dead nameserver (Boost ticket #11964, open since 2016: https://trac.cpp.al/trac10/ticket/11964);
- lookups serialize behind the stuck one;
- a program that forbids hidden threads (embedded, deterministic loops, fork-sensitive code) cannot use it at all.

Christopher Kohlhoff listed "asynchronous DNS operations" under *What's Missing* in the 2005 Asio proposal (https://listarchives.boost.org/Archives/boost/2005/08/92104.php). Twenty years later nobody has proposed one. The C world has c-ares (MIT, used by curl, Node.js, gRPC), adns and udns; C++ has wrappers and nothing native. Asio-based protocol libraries are an accepted Boost genre: Boost.MySQL (2022) and Boost.Redis (2023).

Goal: a Boost-quality, Asio-native, cancellable, thread-free DNS stub resolver, developed standalone and then proposed for formal review.

## 2. Scope

### In scope (v1)

- Stub resolution against recursive nameservers over UDP with TCP retry on truncation (RFC 1034, 1035, 7766).
- Queries for any record type, with typed decoding of A, AAAA, CNAME, NS, PTR, MX, TXT, SRV, SOA, CAA, OPT; unknown types exposed raw.
- A `getaddrinfo`-shaped convenience: host name → addresses (A and AAAA in parallel, search list, ndots, hosts file).
- EDNS0 (RFC 6891) with a 1232-byte advertised payload; fall back to a plain query on FORMERR/NOTIMP from a server that cannot take OPT.
- Platform configuration: `resolv.conf` and `hosts` on POSIX (Linux, BSD, macOS as fallback semantics), Windows (adapter DNS servers via `GetAdaptersAddresses`, search list from the registry, `%SystemRoot%\System32\drivers\etc\hosts`).
- Nameserver failover, `rotate`, retransmit backoff, per-attempt timeouts, `attempts`, glibc-compatible search semantics.
- Asio integration: completion tokens (callbacks, `use_future`, `use_awaitable`, `deferred`), per-operation cancellation via `asio::cancellation_slot`, executors, `any_io_executor`.
- Optional positive/negative TTL cache.
- Forgery resistance (RFC 5452): random 16-bit ID, fresh ephemeral source port per query, strict matching of ID, question and source endpoint, hardened parser.
- Fuzz targets, sanitizer CI, a scripted in-process fake nameserver for tests.

### Out of scope (v1, say so in the docs)

- DNSSEC validation (the AD bit is exposed, not trusted). DNS over TLS/HTTPS. Multicast DNS, LLMNR, NetBIOS. Name Service Switch fidelity (nsswitch.conf plugins, systemd-resolved split DNS, macOS scoped resolvers): this is a DNS client, not a replacement for the OS resolver, and the docs say when to use which. Recursive resolution. Acting as a server. Happy Eyeballs connection racing (that is the caller's job; the library returns both address families).

## 3. Architecture

Three layers. The split is the design decision reviewers will probe most, so keep it clean.

### 3.1 `core` — sans-I/O

No sockets, no clock, no threads, no allocation policy surprises. Everything here is unit-testable with byte arrays and fuzzable.

- **Wire codec**: message header, question, resource records, name compression (pointers must point strictly backwards; wire name ≤ 255 bytes, label ≤ 63), OPT pseudo-record. Encoder for queries; decoder producing a non-owning view over the datagram plus typed record accessors.
- **Record types**: a `record` view with `name()`, `type()`, `class_()`, `ttl()`, `rdata()` and typed `as<a>()`, `as<aaaa>()`, `as<mx>()` ... that validate RDLENGTH against the type (A is exactly 4 bytes, AAAA exactly 16; an embedded name must end inside RDATA). A record failing its type check is reported malformed, never decoded to a zero value.
- **Configuration model**: `config { std::vector<endpoint> nameservers; std::vector<std::string> search; int ndots; duration timeout; int attempts; bool rotate; bool edns0; std::size_t udp_payload; }` plus the hosts-file table. Parsers for the POSIX files live here (pure text → struct); the Windows reader lives in layer 3 because it calls the OS.
- **Stub query state machine** (`core::query`): constructed from a config, a question and options; driven by events (`datagram(server, bytes)`, `stream_bytes(server, bytes)` for TCP with the 2-byte length framing handled inside, `io_error(server, ec)`, `timer_fired()`); emits actions (`send_udp(server, bytes)`, `open_tcp(server)`, `send_tcp(server, bytes)`, `arm_timer(duration)`, `close(server)`, `done(result)`). The caller pulls actions until none remain. This object encodes the whole resolution policy (section 4) and is tested exhaustively against scripted event sequences without a socket in sight.
- **Host lookup composition** (`core::lookup`): search-list expansion, hosts-file short-circuit, literal addresses, A+AAAA fan-out and merge, built on `core::query`.

### 3.2 `asio` — the I/O object

- `basic_resolver<Executor>`, alias `resolver`, constructed from an executor or execution context and a `config` (default: `system_config()`).
- `async_query(name, type, token)` → `response` (all sections as record views over an owned buffer, plus rcode, flags, which server answered, round-trip time).
- `async_lookup(host, lookup_options, token)` → `address_list` (IPv6 then IPv4 in server order; `lookup_options` selects families and whether to consult the hosts file and search list).
- `cancel()` cancels every outstanding operation with `asio::error::operation_aborted`; per-op cancellation through the token's `cancellation_slot` (terminal, partial and total all mean "stop and complete with operation_aborted"; nothing is left half-sent).
- Each UDP query opens a fresh socket (ephemeral port), connects it to the server (so the kernel filters foreign sources and surfaces ICMP unreachable as an error), sends once, waits on `steady_timer`; TCP uses a connected stream with the length prefix.
- Completion always happens through the executor, never inside the initiating call (including hosts-file and literal-address answers).
- No shared state between resolver instances; one resolver is single-threaded in the usual Asio sense (strand or single-threaded io_context); document the threading model exactly as Asio I/O objects do.
- Optional `cache` decorator: positive entries by (name, type) with min TTL of the RRset, negative entries per RFC 2308 (SOA minimum), bounded size, LRU.

### 3.3 `system` — platform configuration

- `system_config()` returns a `config` read from the platform: POSIX `/etc/resolv.conf` + `/etc/hosts` (honour `nameserver` (max 3 like glibc, documented), `search`/`domain` (last wins), `options ndots:n timeout:n attempts:n rotate edns0 single-request`, `LOCALDOMAIN` and `RES_OPTIONS` environment); Windows adapters and registry; everything else → documented defaults (`127.0.0.1:53` like glibc when nothing is configured).
- `config` is a value; the resolver takes it by value. Reloading is the user's call (`resolver::set_config`), not a hidden file watcher.
- The readers are behind a small seam (an interface supplying file text / adapter list / registry values) so that tests inject fixtures on every platform, including the Windows reader on Linux CI.

## 4. Resolution policy (normative)

Match glibc's `res_search` unless noted; reviewers and users compare against `getaddrinfo` behaviour.

1. A literal IPv4/IPv6 address is its own answer. A name in the hosts file is answered from it and never reaches the network (when `lookup_options::use_hosts`, default on).
2. Candidate names: a name ending in `.` is asked as-is only. Otherwise, if it has at least `ndots` dots, as-is first, then each search suffix; else each search suffix, then as-is.
3. For each candidate name, up to `attempts` passes over the nameservers (in order, or rotated when `rotate`). The per-query timeout on pass *p* with *n* servers is glibc's `timeout << p / n`, minimum 1 s.
4. Reply handling: NOERROR with data → done. NXDOMAIN or NOERROR without data → next candidate name. SERVFAIL → next server; if every pass fails and at least one server said SERVFAIL, next candidate name. Timeout, REFUSED, FORMERR (after the EDNS fallback), NOTIMP → next server; when every pass fails, stop with that error (glibc stops here too; it does not try further suffixes). Truncated (TC) → retry the same server over TCP; a truncated UDP answer is never used as the result.
5. A reply is accepted only if ID, question name (case-insensitive), type and class match and it arrived on the socket connected to the server it was sent to. Anything else is dropped silently and the wait continues.
6. CNAME chains are followed within the answer section, at most 16 hops; records of other classes are ignored; answers for owner names other than the current target are ignored; the additional section is never a source of addresses.
7. `async_lookup` issues A and AAAA concurrently (two `core::query` on two sockets) unless `single_request`; completes when both have finished; result order IPv6 then IPv4, each in server order; the error is reported only when both families failed, with the "more informative" error (data-less NOERROR beats NXDOMAIN beats timeout).
8. Error category `dns::error`: `name_not_found`, `no_data`, `server_failure`, `refused`, `format_error`, `not_implemented`, `timeout`, `truncated_tcp_failed`, `malformed_reply`, `name_too_long`, `no_nameservers`, `cancelled` is Asio's `operation_aborted`.

## 5. Quality bar

- **Tests**: `boost/core/lightweight_test.hpp` (no Boost.Test dependency). Codec round-trips and malformed-input tables; config parser fixtures (glibc examples, Windows fixtures); `core::query` driven by scripted event sequences for every row of section 4; Asio layer against an in-process fake nameserver (Asio UDP/TCP) scripted to be silent, SERVFAIL, REFUSED, TC, slow, wrong-ID, wrong-question, CNAME chains, mixed case, compression; a live test behind `BOOST_DNS_LIVE_TEST=1`.
- **Fuzzing**: libFuzzer targets for the decoder and for `core::query` fed random datagrams; run a short budget in CI; OSS-Fuzz application once public.
- **CI**: GitHub Actions matrix GCC 9+, Clang 10+, MSVC 2019+, Linux/macOS/Windows; ASan/UBSan jobs; `-Wall -Wextra -Werror` clean; later the `boost-ci` reusable workflows and a Boost superproject build.
- **Docs**: Asciidoc + Antora (Boost's current toolchain): quick start, `async_lookup` vs `async_query`, cancellation, threading, configuration, policy table (section 4 verbatim), comparison with Asio's resolver and with c-ares, security notes, limitations (section 2), reference generated from the headers.
- **No blocking call anywhere** in the library except reading the small configuration files at `system_config()` time, documented.

## 6. Repository layout and conventions

```
boost-dns/
  include/boost/dns/            public headers (header-only; BOOST_DNS_SEPARATE_COMPILATION optional, Asio/Beast style)
  include/boost/dns/impl/       template implementations
  include/boost/dns/detail/
  src/                          the single TU for separate compilation
  test/                         unit + fake-server tests
  fuzz/
  example/
  doc/                          Antora
  build.jam                     b2 (added at M4)
  CMakeLists.txt                standalone and superproject-compatible (BOOST_SUPERPROJECT_VERSION)
  meta/libraries.json
  LICENSE_1_0.txt  README.md  SPEC.md (this file)
```

- C++17 minimum. Boost.Asio (not standalone Asio). Dependencies: Boost.Asio, Boost.Core, Boost.System, Boost.Config, Boost.Assert; nothing else without a written reason.
- Boost style: `snake_case` everything, `detail` namespace for internals, include guards `BOOST_DNS_<PATH>_HPP`, no `using namespace` in headers, `clang-format` config in the repo (4 spaces, 100 columns, Allman-free K&R like Asio). Doxygen comments on every public entity.
- Commits: imperative subject under 72 chars, body explains why. Small, reviewable.
- Nothing is copied from any other code base. Prior art may be read for policy and pitfalls; code is written fresh under BSL-1.0.

## 7. Milestones (each ends green on CI with tests and docs for what it adds)

- **M1 core codec + config parsers**: encode/decode, typed records with RDLENGTH checks, compression hardening, POSIX config and hosts parsers, fuzz target for the decoder.
- **M2 `core::query` + `core::lookup`**: the whole section 4 policy as a sans-I/O machine with scripted tests; second fuzz target.
- **M3 Asio resolver**: `async_query`, `async_lookup`, cancellation, fake-nameserver tests, examples (callback, coroutine, future), live test.
- **M4 platform + build**: Windows config reader with fixtures, macOS job, `build.jam`, superproject build, sanitizer jobs.
- **M5 cache, docs, polish**: TTL cache, Antora docs complete, README with a comparison table, announcement draft for the Boost developers list asking for informal feedback.
- **M6 review** (human-driven): address list feedback, find a review manager, formal review request, 10-day review, conditional-acceptance fixes.

## 8. Prior art to read (not copy)

- c-ares: `src/lib/ares_sysconfig_win.c` (Windows configuration), `ares_process.c` (failover), `ares_addrinfo*.c`; man pages `ares_process_fds(3)`, `ares_init_options(3)`. CVE-2025-31498 (use-after-free in `read_answers()` when a query is re-enqueued after a send failure) is the class of bug the sans-I/O split exists to make impossible: https://security.alpinelinux.org/vuln/CVE-2025-31498
- Go `net/dnsclient_unix.go` and `net/dnsconfig_unix.go`: a pure stub resolver with glibc-compatible search semantics, readable in an afternoon.
- hickory-resolver (Rust): config model and cache design.
- glibc `resolv/res_send.c`, `res_query.c`, `res_init.c`, and `resolv.conf(5)`: the policy being matched.
- RFCs: 1034, 1035, 2181, 2308 (negative caching), 3596 (AAAA), 5452 (forgery resilience), 6891 (EDNS0), 7766 (TCP), 8020, 8482 (ANY).

## 9. What the human owner does

Picks the repository name and organisation, is the named author on the mailing list, answers the review thread in person, holds the keys (GitHub, CI secrets, OSS-Fuzz contact), and decides when M6 starts. Everything else can be built and drafted by an agent working from this document.
