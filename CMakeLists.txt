#
# Copyright (c) 2026 Pavel Radzivilovsky (pavel at teramips dot com)
#
# Distributed under the Boost Software License, Version 1.0. (See accompanying
# file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)
#

cmake_minimum_required(VERSION 3.16...3.31)

if(BOOST_SUPERPROJECT_VERSION)
    set(BOOST_DNS_VERSION "${BOOST_SUPERPROJECT_VERSION}")
else()
    set(BOOST_DNS_VERSION 0.1.0)
endif()

project(boost_dns VERSION "${BOOST_DNS_VERSION}" LANGUAGES CXX)

add_library(boost_dns INTERFACE)
add_library(Boost::dns ALIAS boost_dns)

target_include_directories(boost_dns INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_compile_features(boost_dns INTERFACE cxx_std_17)

if(BOOST_SUPERPROJECT_VERSION)
    # Built as part of the Boost superproject: depend on the modular targets.
    target_link_libraries(boost_dns INTERFACE
        Boost::asio
        Boost::assert
        Boost::config
        Boost::core
        Boost::system)
    if(WIN32)
        target_link_libraries(boost_dns INTERFACE iphlpapi advapi32)
    endif()

    if(BUILD_TESTING AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test/CMakeLists.txt")
        add_subdirectory(test)
    endif()
else()
    # Standalone build. Boost is taken from BOOST_DNS_BOOST_INCLUDE_DIR (a
    # directory containing boost/, e.g. an unpacked release archive) when set,
    # and from an installed BoostConfig.cmake otherwise.
    set(BOOST_DNS_BOOST_INCLUDE_DIR "" CACHE PATH
        "Directory containing boost/ headers; empty to use find_package(Boost)")

    if(BOOST_DNS_BOOST_INCLUDE_DIR)
        # SYSTEM, so that Boost's own headers are held to Boost's warning
        # level and not to the strict one the tests build with.
        target_include_directories(boost_dns SYSTEM INTERFACE "${BOOST_DNS_BOOST_INCLUDE_DIR}")
    else()
        find_package(Boost 1.81 REQUIRED CONFIG)
        target_link_libraries(boost_dns INTERFACE Boost::headers)
    endif()

    find_package(Threads REQUIRED)
    target_link_libraries(boost_dns INTERFACE Threads::Threads)
    if(WIN32)
        target_link_libraries(boost_dns INTERFACE ws2_32 mswsock iphlpapi advapi32)
    endif()

    if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
        set(BOOST_DNS_IS_ROOT ON)
    else()
        set(BOOST_DNS_IS_ROOT OFF)
    endif()

    # The Corosio resolver needs Boost.Corosio and Boost.Capy, which are not
    # yet part of a Boost release: point these at their source trees to
    # build its tests.
    set(BOOST_DNS_CAPY_SOURCE_DIR "" CACHE PATH "Boost.Capy source tree, for the Corosio resolver")
    set(BOOST_DNS_COROSIO_SOURCE_DIR "" CACHE PATH "Boost.Corosio source tree, for the Corosio resolver")
    if(BOOST_DNS_CAPY_SOURCE_DIR AND BOOST_DNS_COROSIO_SOURCE_DIR)
        set(BOOST_CAPY_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        set(BOOST_CAPY_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
        set(BOOST_COROSIO_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        set(BOOST_COROSIO_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
        set(BOOST_COROSIO_BUILD_BENCH OFF CACHE BOOL "" FORCE)
        add_subdirectory("${BOOST_DNS_CAPY_SOURCE_DIR}" deps/capy EXCLUDE_FROM_ALL)
        add_subdirectory("${BOOST_DNS_COROSIO_SOURCE_DIR}" deps/corosio EXCLUDE_FROM_ALL)
    endif()

    option(BOOST_DNS_BUILD_TESTS "Build the Boost.DNS tests" ${BOOST_DNS_IS_ROOT})
    option(BOOST_DNS_BUILD_FUZZERS "Build the Boost.DNS libFuzzer targets (clang only)" OFF)
    option(BOOST_DNS_BUILD_EXAMPLES "Build the Boost.DNS examples" ${BOOST_DNS_IS_ROOT})

    if(BOOST_DNS_BUILD_TESTS OR BOOST_DNS_BUILD_FUZZERS)
        include(CTest)
    endif()
    if(BOOST_DNS_BUILD_TESTS)
        add_subdirectory(test)
    endif()
    if(BOOST_DNS_BUILD_FUZZERS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/CMakeLists.txt")
        add_subdirectory(fuzz)
    endif()
    if(BOOST_DNS_BUILD_EXAMPLES AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/example/CMakeLists.txt")
        add_subdirectory(example)
    endif()
endif()
