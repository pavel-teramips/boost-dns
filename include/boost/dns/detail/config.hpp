//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_DETAIL_CONFIG_HPP
#define BOOST_DNS_DETAIL_CONFIG_HPP

#include <boost/config.hpp>

// Boost.DNS requires C++17.
#if !defined(BOOST_DNS_DOXYGEN)
#if (defined(_MSVC_LANG) && _MSVC_LANG < 201703L) || (!defined(_MSVC_LANG) && __cplusplus < 201703L)
#error "Boost.DNS requires a C++17 compiler"
#endif
#endif

// Header-only by default, like Boost.Asio and Boost.Beast. Define
// BOOST_DNS_SEPARATE_COMPILATION to compile the non-template parts once, in a
// translation unit that includes <boost/dns/src.hpp>.
#if defined(BOOST_DNS_HEADER_ONLY) && defined(BOOST_DNS_SEPARATE_COMPILATION)
#error "BOOST_DNS_HEADER_ONLY and BOOST_DNS_SEPARATE_COMPILATION are mutually exclusive"
#endif

#if !defined(BOOST_DNS_SEPARATE_COMPILATION) && !defined(BOOST_DNS_HEADER_ONLY)
#define BOOST_DNS_HEADER_ONLY 1
#endif

#if defined(BOOST_DNS_HEADER_ONLY)
#define BOOST_DNS_DECL inline
#else
#if defined(BOOST_DNS_DYN_LINK)
#if defined(BOOST_DNS_SOURCE)
#define BOOST_DNS_DECL BOOST_SYMBOL_EXPORT
#else
#define BOOST_DNS_DECL BOOST_SYMBOL_IMPORT
#endif
#else
#define BOOST_DNS_DECL
#endif
#endif

#endif // BOOST_DNS_DETAIL_CONFIG_HPP
