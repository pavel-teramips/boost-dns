#
# Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
#
# Distributed under the Boost Software License, Version 1.0. (See accompanying
# file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
#

# Strict warnings for the library's own tests. The headers must compile clean
# under these on every supported compiler. Inside the Boost superproject every
# library's headers are on ordinary include paths, so there the tests keep the
# compiler's defaults rather than hold Boost's other headers to this level.
add_library(boost_dns_test_options INTERFACE)
if(BOOST_SUPERPROJECT_VERSION)
    if(MSVC)
        target_compile_definitions(boost_dns_test_options INTERFACE
            _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    endif()
elseif(MSVC)
    target_compile_options(boost_dns_test_options INTERFACE /W4 /WX /permissive-)
    target_compile_definitions(boost_dns_test_options INTERFACE
        _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(boost_dns_test_options INTERFACE
        -Wall -Wextra -Wpedantic -Werror -Wconversion -Wsign-conversion -Wshadow)
endif()

# boost_dns_test(<name> SOURCES ... [DEFINES ...] [LIBRARIES ...] [FEATURES ...])
# builds a test program against the library and registers it with CTest, or
# with the Boost superproject's test machinery when built there.
include(BoostTest OPTIONAL RESULT_VARIABLE BOOST_DNS_HAVE_BOOST_TEST)

function(boost_dns_test name)
    cmake_parse_arguments(ARG "" "" "SOURCES;DEFINES;LIBRARIES;FEATURES" ${ARGN})
    if(BOOST_DNS_HAVE_BOOST_TEST)
        boost_test(TYPE run NAME boost_dns_${name} SOURCES ${ARG_SOURCES}
            LINK_LIBRARIES Boost::dns boost_dns_test_options ${ARG_LIBRARIES}
            COMPILE_DEFINITIONS ${ARG_DEFINES}
            COMPILE_FEATURES ${ARG_FEATURES})
    else()
        add_executable(boost_dns_${name} ${ARG_SOURCES})
        target_link_libraries(boost_dns_${name} PRIVATE Boost::dns boost_dns_test_options ${ARG_LIBRARIES})
        if(ARG_DEFINES)
            target_compile_definitions(boost_dns_${name} PRIVATE ${ARG_DEFINES})
        endif()
        if(ARG_FEATURES)
            target_compile_features(boost_dns_${name} PRIVATE ${ARG_FEATURES})
        endif()
        add_test(NAME boost_dns_${name} COMMAND boost_dns_${name})
    endif()
endfunction()

function(boost_dns_unit_test name)
    boost_dns_test(${name} SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/unit/${name}.cpp")
endfunction()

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
boost_dns_test(live SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/live/live.cpp")

# The library's single translation unit compiled into the program.
boost_dns_test(separate_compilation
    SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/unit/separate_compilation.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/../src/src.cpp"
    DEFINES BOOST_DNS_SEPARATE_COMPILATION)

# The Corosio resolver, when Boost.Corosio is available (C++20). Corosio's
# headers are not held to the strict warning level.
if(TARGET Boost::corosio)
    add_executable(boost_dns_corosio_resolver
        "${CMAKE_CURRENT_SOURCE_DIR}/corosio/corosio_resolver.cpp")
    target_link_libraries(boost_dns_corosio_resolver PRIVATE Boost::dns Boost::corosio)
    target_compile_features(boost_dns_corosio_resolver PRIVATE cxx_std_20)
    add_test(NAME boost_dns_corosio_resolver COMMAND boost_dns_corosio_resolver)
    if(TARGET tests)
        add_dependencies(tests boost_dns_corosio_resolver)
    endif()
endif()
