//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_IMPL_ENDPOINT_IPP
#define BOOST_DNS_IMPL_ENDPOINT_IPP

#include <boost/dns/endpoint.hpp>

namespace boost {
namespace dns {

std::string to_string(const endpoint& e)
{
    std::string out;
    if (e.address.is_v6()) {
        out.push_back('[');
        out += e.address.to_string();
        out.push_back(']');
    } else {
        out = e.address.to_string();
    }
    out.push_back(':');
    out += std::to_string(e.port);
    return out;
}

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_IMPL_ENDPOINT_IPP
