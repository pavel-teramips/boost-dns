//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_SRC_HPP
#define BOOST_DNS_SRC_HPP

// This file is meant to be included once, in a translation unit of a program
// built with BOOST_DNS_SEPARATE_COMPILATION defined. It compiles every
// non-template function of the library (see src/src.cpp).

#define BOOST_DNS_SOURCE

#include <boost/dns/detail/config.hpp>

#if defined(BOOST_DNS_HEADER_ONLY)
#error "Do not compile Boost.DNS library source with BOOST_DNS_HEADER_ONLY defined"
#endif

#include <boost/dns/impl/cache.ipp>
#include <boost/dns/impl/encoder.ipp>
#include <boost/dns/impl/endpoint.ipp>
#include <boost/dns/impl/error.ipp>
#include <boost/dns/impl/hosts.ipp>
#include <boost/dns/impl/lookup.ipp>
#include <boost/dns/impl/message.ipp>
#include <boost/dns/impl/name.ipp>
#include <boost/dns/impl/rdata.ipp>
#include <boost/dns/impl/resolv_conf.ipp>
#include <boost/dns/impl/response.ipp>
#include <boost/dns/impl/system.ipp>
#include <boost/dns/impl/types.ipp>

#include <boost/dns/core/impl/lookup.ipp>
#include <boost/dns/core/impl/query.ipp>

#endif // BOOST_DNS_SRC_HPP
