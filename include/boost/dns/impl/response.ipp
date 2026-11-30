//
// Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
//
// Distributed under the Boost Software License, Version 1.0. (See accompanying
// file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
//

#ifndef BOOST_DNS_IMPL_RESPONSE_IPP
#define BOOST_DNS_IMPL_RESPONSE_IPP

#include <boost/dns/response.hpp>

namespace boost {
namespace dns {

message_view response::message() const noexcept
{
    // The resolver only stores replies that parsed; an empty response
    // yields an empty view.
    auto view = message_view::parse(message_);
    return view.has_value() ? *view : message_view();
}

} // namespace dns
} // namespace boost

#endif // BOOST_DNS_IMPL_RESPONSE_IPP
