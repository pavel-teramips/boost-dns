#
# Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
#
# Distributed under the Boost Software License, Version 1.0. (See accompanying
# file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
#

# Strict warnings for the library's own tests. The headers must compile clean
# under these on every supported compiler.
add_library(boost_dns_test_options INTERFACE)
if(MSVC)
    target_compile_options(boost_dns_test_options INTERFACE /W4 /WX /permissive-)
    target_compile_definitions(boost_dns_test_options INTERFACE
        _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(boost_dns_test_options INTERFACE
        -Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion -Wshadow)
endif()

# boost_dns_unit_test(<name> [DEFINES ...]) builds test/unit/<name>.cpp against
# the library and registers it with CTest (or with the Boost superproject's
# test machinery when built there).
include(BoostTest OPTIONAL RESULT_VARIABLE BOOST_DNS_HAVE_BOOST_TEST)

function(boost_dns_unit_test name)
    cmake_parse_arguments(ARG "" "" "DEFINES" ${ARGN})
    set(source "${CMAKE_CURRENT_SOURCE_DIR}/unit/${name}.cpp")
    if(BOOST_DNS_HAVE_BOOST_TEST)
        boost_test(TYPE run NAME boost_dns_${name} SOURCES ${source}
            LINK_LIBRARIES Boost::dns boost_dns_test_options
            COMPILE_DEFINITIONS ${ARG_DEFINES})
    else()
        add_executable(boost_dns_${name} ${source})
        target_link_libraries(boost_dns_${name} PRIVATE Boost::dns boost_dns_test_options)
        if(ARG_DEFINES)
            target_compile_definitions(boost_dns_${name} PRIVATE ${ARG_DEFINES})
        endif()
        add_test(NAME boost_dns_${name} COMMAND boost_dns_${name})
    endif()
endfunction()

# Unit tests are added here as the library grows.
boost_dns_unit_test(error)
boost_dns_unit_test(types)
boost_dns_unit_test(name)
boost_dns_unit_test(encoder)
boost_dns_unit_test(message)
boost_dns_unit_test(rdata)
boost_dns_unit_test(hosts)
boost_dns_unit_test(resolv_conf)
boost_dns_unit_test(lookup)
boost_dns_unit_test(core_query)
boost_dns_unit_test(core_lookup)
boost_dns_unit_test(cache)
boost_dns_unit_test(system)
boost_dns_unit_test(resolver)

# Against the machine's own nameservers; does nothing unless BOOST_DNS_LIVE_TEST=1.
add_executable(boost_dns_live "${CMAKE_CURRENT_SOURCE_DIR}/live/live.cpp")
target_link_libraries(boost_dns_live PRIVATE Boost::dns boost_dns_test_options)
add_test(NAME boost_dns_live COMMAND boost_dns_live)

# The Corosio resolver, when Boost.Corosio is available (C++20).
if(TARGET Boost::corosio)
    add_executable(boost_dns_corosio_resolver
        "${CMAKE_CURRENT_SOURCE_DIR}/corosio/corosio_resolver.cpp")
    target_link_libraries(boost_dns_corosio_resolver PRIVATE Boost::dns Boost::corosio)
    target_compile_features(boost_dns_corosio_resolver PRIVATE cxx_std_20)
    add_test(NAME boost_dns_corosio_resolver COMMAND boost_dns_corosio_resolver)
endif()

# The library compiled once, for the separate-compilation test.
add_library(boost_dns_compiled STATIC "${CMAKE_CURRENT_SOURCE_DIR}/../src/src.cpp")
target_link_libraries(boost_dns_compiled PUBLIC Boost::dns boost_dns_test_options)
target_compile_definitions(boost_dns_compiled PUBLIC BOOST_DNS_SEPARATE_COMPILATION)

add_executable(boost_dns_separate_compilation
    "${CMAKE_CURRENT_SOURCE_DIR}/unit/separate_compilation.cpp")
target_link_libraries(boost_dns_separate_compilation PRIVATE boost_dns_compiled)
add_test(NAME boost_dns_separate_compilation COMMAND boost_dns_separate_compilation)
