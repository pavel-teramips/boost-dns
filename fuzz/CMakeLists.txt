#
# Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
#
# Distributed under the Boost Software License, Version 1.0. (See accompanying
# file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
#

# libFuzzer targets. Built only with BOOST_DNS_BUILD_FUZZERS=ON and a clang
# toolchain; each target also registers a short smoke run with CTest.

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "BOOST_DNS_BUILD_FUZZERS needs clang: libFuzzer is part of its runtime")
endif()

set(BOOST_DNS_FUZZ_SMOKE_SECONDS 10 CACHE STRING
    "Seconds each fuzz target runs when invoked through CTest")

set(BOOST_DNS_FUZZ_FLAGS -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)

function(boost_dns_fuzzer name)
    set(target boost_dns_fuzz_${name})
    add_executable(${target} ${name}.cpp)
    target_link_libraries(${target} PRIVATE Boost::dns)
    target_compile_options(${target} PRIVATE ${BOOST_DNS_FUZZ_FLAGS} -g -O1 -Wall -Wextra -Werror)
    target_link_options(${target} PRIVATE ${BOOST_DNS_FUZZ_FLAGS})

    # New inputs go to a directory in the build tree; the seeds stay read-only.
    set(work "${CMAKE_CURRENT_BINARY_DIR}/corpus-${name}")
    file(MAKE_DIRECTORY "${work}")
    add_test(NAME ${target}_smoke
        COMMAND ${target} -max_total_time=${BOOST_DNS_FUZZ_SMOKE_SECONDS}
                "${work}" "${CMAKE_CURRENT_SOURCE_DIR}/corpus/${name}")
endfunction()

boost_dns_fuzzer(decode)
boost_dns_fuzzer(config)
boost_dns_fuzzer(core)
