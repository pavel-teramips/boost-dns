#
# Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
#
# Distributed under the Boost Software License, Version 1.0. (See accompanying
# file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
#

function(boost_dns_example name)
    add_executable(boost_dns_example_${name} ${name}.cpp)
    target_link_libraries(boost_dns_example_${name} PRIVATE Boost::dns)
endfunction()

boost_dns_example(lookup)
boost_dns_example(lookup_future)
boost_dns_example(query)

if(NOT WIN32)
    boost_dns_example(core_poll)
endif()

# Coroutines need C++20 and a compiler that has them.
include(CheckCXXSourceCompiles)
set(CMAKE_REQUIRED_FLAGS "${CMAKE_CXX20_STANDARD_COMPILE_OPTION}")
check_cxx_source_compiles("
#include <coroutine>
int main() { std::coroutine_handle<> h; (void)h; }" BOOST_DNS_HAVE_COROUTINES)
unset(CMAKE_REQUIRED_FLAGS)
if(BOOST_DNS_HAVE_COROUTINES)
    boost_dns_example(lookup_coroutine)
    target_compile_features(boost_dns_example_lookup_coroutine PRIVATE cxx_std_20)
endif()

if(TARGET Boost::corosio)
    boost_dns_example(corosio_lookup)
    target_link_libraries(boost_dns_example_corosio_lookup PRIVATE Boost::corosio)
    target_compile_features(boost_dns_example_corosio_lookup PRIVATE cxx_std_20)
endif()
