//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_RESOLVER_HPP
#define BOOST_DNS_RESOLVER_HPP

#include <boost/dns/cache.hpp>
#include <boost/dns/config.hpp>
#include <boost/dns/core/lookup.hpp>
#include <boost/dns/core/query.hpp>
#include <boost/dns/detail/asio_driver.hpp>
#include <boost/dns/detail/config.hpp>
#include <boost/dns/detail/random.hpp>
#include <boost/dns/lookup.hpp>
#include <boost/dns/message.hpp>
#include <boost/dns/response.hpp>
#include <boost/dns/system.hpp>
#include <boost/dns/types.hpp>

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/associated_cancellation_slot.hpp>
#include <boost/asio/associated_executor.hpp>
#include <boost/asio/async_result.hpp>
#include <boost/asio/cancellation_type.hpp>
#include <boost/asio/default_completion_token.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/system/error_code.hpp>

#include <algorithm>
#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace boost {
namespace dns {

namespace detail {

// An operation that owns its completion handler, and delivers to it through
// the handler's associated executor exactly once.
template <class Core, class Executor, class Handler, class Result>
class resolver_operation final : public asio_driver<Core, Executor> {
public:
    using handler_executor = boost::asio::associated_executor_t<Handler, Executor>;

    resolver_operation(const Executor& ex, Core core, std::size_t udp_buffer_size, Handler&& h)
        : asio_driver<Core, Executor>(ex, std::move(core), udp_buffer_size)
        , handler_(std::move(h))
        , work_(boost::asio::get_associated_executor(*handler_, ex))
    {}

    // Connects the handler's cancellation slot, if it has one: terminal,
    // partial and total cancellation all stop the operation, and nothing is
    // left half-sent.
    void connect_slot()
    {
        auto slot = boost::asio::get_associated_cancellation_slot(*handler_);
        if (slot.is_connected()) {
            std::weak_ptr<operation_base> weak = this->shared_from_this();
            slot.assign([weak](boost::asio::cancellation_type type) {
                if (type == boost::asio::cancellation_type::none) {
                    return;
                }
                if (auto self = weak.lock()) {
                    self->cancel_from_outside();
                }
            });
        }
    }

private:
    void on_done() override
    {
        Handler handler = std::move(*handler_);
        handler_.reset();
        boost::system::error_code ec;
        Result result = make_result(ec);
        handler_executor ex = work_.get_executor();
        work_.reset();
        // The slot is cleared on the handler's executor, where its signal is
        // emitted, not on this operation's strand: clearing it here could race
        // with an emit in progress on another thread. The handler left in the
        // slot until then holds only a weak pointer to this operation.
        auto slot = boost::asio::get_associated_cancellation_slot(handler);
        boost::asio::dispatch(ex, [handler = std::move(handler), slot, ec,
                                   result = std::move(result)]() mutable {
            if (slot.is_connected()) {
                slot.clear();
            }
            std::move(handler)(ec, std::move(result));
        });
    }

    Result make_result(boost::system::error_code& ec)
    {
        if constexpr (std::is_same_v<Core, core::lookup>) {
            ec = this->core().error();
            return ec ? lookup_result() : this->core().result();
        } else {
            const core::query_result& r = this->core().result();
            ec = r.error;
            if (r.message.empty()) {
                return response();
            }
            if (r.from_cache) {
                return response(r.message, endpoint(), false, {}, true);
            }
            const endpoint server = servers_.at(r.server);
            return response(r.message, server, r.tcp, this->round_trip(server, r.tcp));
        }
    }

public:
    std::vector<endpoint> servers_;
    std::shared_ptr<dns::cache> cache_; // kept alive for the core's pointer

private:
    std::optional<Handler> handler_;
    boost::asio::executor_work_guard<handler_executor> work_;
};

// The resolver's record of its operations in flight, for cancel().
struct operation_registry {
    std::vector<std::weak_ptr<operation_base>> operations;

    void add(const std::shared_ptr<operation_base>& op)
    {
        operations.erase(std::remove_if(operations.begin(), operations.end(),
                                        [](const std::weak_ptr<operation_base>& w) {
                                            return w.expired();
                                        }),
                         operations.end());
        operations.push_back(op);
    }

    void cancel_all()
    {
        for (const std::weak_ptr<operation_base>& w : operations) {
            if (auto op = w.lock()) {
                op->cancel_from_outside();
            }
        }
        operations.clear();
    }
};

} // namespace detail

/** An asynchronous DNS stub resolver: Boost.DNS's I/O object for Asio.

    It looks names up the way glibc's stub resolver does (the
    xref:policy.adoc[resolution policy]) without a thread of its own: every
    lookup runs on sockets and a timer of the resolver's executor, can be
    cancelled at any time, and never blocks.

    @par Thread safety
    Distinct objects: safe. Shared objects: unsafe, as for every Asio I/O
    object. Operations run on strands of their own, so the executor may be a
    multi-threaded `io_context`.

    @par Example
    @code
    boost::asio::io_context ioc;
    boost::dns::resolver r(ioc);
    r.async_lookup("www.boost.org", [](boost::system::error_code ec, boost::dns::lookup_result res) {
        if (!ec)
            for (auto& a : res.addresses)
                std::cout << a << '\n';
    });
    ioc.run();
    @endcode
*/
template <class Executor = boost::asio::any_io_executor>
class basic_resolver {
public:
    /// The type of the executor the resolver's operations run on.
    using executor_type = Executor;

    /// Rebinds the resolver to another executor type.
    template <class OtherExecutor>
    struct rebind_executor {
        using other = basic_resolver<OtherExecutor>;
    };

    /// A resolver using the system's configuration (@ref system_config).
    explicit basic_resolver(const executor_type& ex)
        : basic_resolver(ex, system_config())
    {}

    /// A resolver using `c`.
    basic_resolver(const executor_type& ex, config c)
        : executor_(ex)
        , config_(std::move(c))
        , registry_(std::make_shared<detail::operation_registry>())
    {}

    /// A resolver on the context's executor, using the system's configuration.
    template <class ExecutionContext,
              class = std::enable_if_t<
                  std::is_convertible_v<ExecutionContext&, boost::asio::execution_context&>>>
    explicit basic_resolver(ExecutionContext& context)
        : basic_resolver(context.get_executor())
    {}

    /// A resolver on the context's executor, using `c`.
    template <class ExecutionContext,
              class = std::enable_if_t<
                  std::is_convertible_v<ExecutionContext&, boost::asio::execution_context&>>>
    basic_resolver(ExecutionContext& context, config c)
        : basic_resolver(context.get_executor(), std::move(c))
    {}

    /** Takes over `other`'s configuration, cache and operations in flight.
        `other` stays usable, as an Asio I/O object does: same executor, an
        empty configuration (so its lookups fail with `error::no_nameservers`
        until `set_config`), no cache.
    */
    basic_resolver(basic_resolver&& other) noexcept(
        std::is_nothrow_copy_constructible_v<executor_type>)
        : executor_(other.executor_)
        , config_(std::move(other.config_))
        , cache_(std::move(other.cache_))
        , registry_(std::move(other.registry_))
        , rotation_(other.rotation_)
    {
        other.config_ = config();
    }

    /// Cancels this resolver's operations, then takes over `other`'s, as the move constructor.
    basic_resolver& operator=(basic_resolver&& other)
    {
        if (this != &other) {
            cancel();
            executor_ = other.executor_;
            config_ = std::move(other.config_);
            cache_ = std::move(other.cache_);
            registry_ = std::move(other.registry_);
            rotation_ = other.rotation_;
            other.config_ = config();
        }
        return *this;
    }
    basic_resolver(const basic_resolver&) = delete;
    basic_resolver& operator=(const basic_resolver&) = delete;

    /// Cancels every operation in flight; each completes with `operation_aborted`.
    ~basic_resolver() { cancel(); }

    /// The executor the resolver's operations run on.
    executor_type get_executor() const noexcept { return executor_; }

    /// The configuration later operations use.
    const config& get_config() const noexcept { return config_; }

    /// Replaces the configuration; operations already in flight keep theirs.
    void set_config(config c) { config_ = std::move(c); }

    /** Gives the resolver a cache, consulted before asking and filled with
        the answers; null for none (the default). Operations in flight keep
        the one they started with. One cache may serve several resolvers.
    */
    void set_cache(std::shared_ptr<dns::cache> c) { cache_ = std::move(c); }

    /// The resolver's cache; null for none.
    const std::shared_ptr<dns::cache>& get_cache() const noexcept { return cache_; }

    /** Cancels every operation in flight. Each completes with
        `boost::asio::error::operation_aborted`, through its handler's
        executor, as soon as that executor runs it.
    */
    void cancel()
    {
        if (registry_) {
            registry_->cancel_all();
        }
    }

    /** Looks up the addresses of a host.

        The host may be an address literal, a name in the hosts file, or a
        name the nameservers know, with the search list applied (see
        @ref lookup_options).

        @param host A host name or an address literal; copied.
        @param options Families, hosts file, search list.
        @param token The completion token; the handler's signature is
        `void(boost::system::error_code, lookup_result)`.

        The handler is never invoked from inside this function. Errors:
        those of @ref core::lookup.
    */
    template <class CompletionToken =
                  boost::asio::default_completion_token_t<executor_type>>
    auto async_lookup(std::string_view host, const lookup_options& options,
                      CompletionToken&& token =
                          boost::asio::default_completion_token_t<executor_type>())
    {
        return boost::asio::async_initiate<CompletionToken,
                                           void(boost::system::error_code, lookup_result)>(
            [this](auto handler, std::string h, lookup_options o) {
                core::lookup l(config_, std::move(h), o, &detail::random_id, next_server(),
                               cache_.get());
                launch<core::lookup, lookup_result>(std::move(l), std::move(handler));
            },
            token, std::string(host), options);
    }

    /// Looks up both address families of a host, with the default options.
    template <class CompletionToken =
                  boost::asio::default_completion_token_t<executor_type>>
    auto async_lookup(std::string_view host,
                      CompletionToken&& token =
                          boost::asio::default_completion_token_t<executor_type>())
    {
        return async_lookup(host, lookup_options(), std::forward<CompletionToken>(token));
    }

    /** Asks the nameservers one question, for the name exactly as given (no
        search list, no hosts file), as `res_query` does.

        @param q The question, of any type and class.
        @param settings Flags (RD, CD, DO); `first_server`, `channel_tag` and
        `cache` are the resolver's to set and are ignored.
        @param token The completion token; the handler's signature is
        `void(boost::system::error_code, response)`. With
        `error::name_not_found` and `error::no_data` the response holds the
        server's reply.
    */
    template <class CompletionToken =
                  boost::asio::default_completion_token_t<executor_type>>
    auto async_query(const question& q, const core::query_settings& settings,
                     CompletionToken&& token =
                         boost::asio::default_completion_token_t<executor_type>())
    {
        return boost::asio::async_initiate<CompletionToken,
                                           void(boost::system::error_code, response)>(
            [this](auto handler, question qq, core::query_settings s) {
                s.first_server = next_server();
                s.channel_tag = 0;
                s.cache = cache_.get();
                core::query qy(config_, std::move(qq), detail::random_id(), s);
                launch<core::query, response>(std::move(qy), std::move(handler));
            },
            token, q, settings);
    }

    /// Asks the nameservers for the records of `type` at `name`, class IN.
    template <class CompletionToken =
                  boost::asio::default_completion_token_t<executor_type>>
    auto async_query(std::string_view name, rr_type type,
                     CompletionToken&& token =
                         boost::asio::default_completion_token_t<executor_type>())
    {
        question q;
        q.name = std::string(name);
        q.type = type;
        q.class_ = rr_class::in;
        return async_query(q, core::query_settings(), std::forward<CompletionToken>(token));
    }

private:
    std::size_t next_server() noexcept { return config_.rotate ? rotation_++ : 0; }

    std::size_t udp_buffer_size() const noexcept
    {
        return std::max<std::size_t>(std::min<std::size_t>(config_.udp_payload, max_message_size),
                                     512);
    }

    template <class Core, class Result, class Handler>
    void launch(Core c, Handler&& handler)
    {
        using op_type = detail::resolver_operation<Core, executor_type, std::decay_t<Handler>, Result>;
        auto op = std::make_shared<op_type>(executor_, std::move(c), udp_buffer_size(),
                                            std::forward<Handler>(handler));
        op->servers_ = config_.nameservers;
        op->cache_ = cache_;
        op->connect_slot();
        if (!registry_) {
            registry_ = std::make_shared<detail::operation_registry>(); // moved from
        }
        registry_->add(op);
        op->launch();
    }

    executor_type executor_;
    config config_;
    std::shared_ptr<dns::cache> cache_;
    std::shared_ptr<detail::operation_registry> registry_;
    std::size_t rotation_ = 0;
};

/// The resolver on the type-erased Asio executor.
using resolver = basic_resolver<>;

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_RESOLVER_HPP
