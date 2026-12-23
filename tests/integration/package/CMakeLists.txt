cmake_minimum_required(VERSION 3.25)
project(mdnspp_package_probe LANGUAGES CXX)

set(MDNSPP_PROBE "version" CACHE STRING "Scenario that selects the find_package request")
set(MDNSPP_PROBE_VERSION "" CACHE STRING "Version requested by the version scenario")

if (MDNSPP_PROBE STREQUAL "version")
    find_package(mdnspp ${MDNSPP_PROBE_VERSION} CONFIG REQUIRED)
elseif (MDNSPP_PROBE STREQUAL "asio_required" OR MDNSPP_PROBE STREQUAL "asio_visible")
    find_package(mdnspp CONFIG REQUIRED COMPONENTS asio)
elseif (MDNSPP_PROBE STREQUAL "asio_optional")
    find_package(mdnspp CONFIG REQUIRED OPTIONAL_COMPONENTS asio)
elseif (MDNSPP_PROBE STREQUAL "asio_none")
    find_package(mdnspp CONFIG REQUIRED)
elseif (MDNSPP_PROBE STREQUAL "inproc_only")
    find_package(mdnspp CONFIG REQUIRED COMPONENTS inproc)
else ()
    message(FATAL_ERROR "unknown probe '${MDNSPP_PROBE}'")
endif ()

message(STATUS "probe=${MDNSPP_PROBE}")
message(STATUS "mdnspp_FOUND=${mdnspp_FOUND}")
message(STATUS "mdnspp_VERSION=${mdnspp_VERSION}")
message(STATUS "mdnspp_asio_FOUND=${mdnspp_asio_FOUND}")

if (TARGET mdnspp::asio)
    get_target_property(asio_links mdnspp::asio INTERFACE_LINK_LIBRARIES)
    message(STATUS "asio_links=${asio_links}")
endif ()

if (MDNSPP_PROBE STREQUAL "inproc_only")
    get_target_property(inproc_links mdnspp::inproc INTERFACE_LINK_LIBRARIES)
    message(STATUS "inproc_links=${inproc_links}")
    list(FIND inproc_links mdnspp::testing testing_index)
    if (testing_index EQUAL -1)
        message(STATUS "inproc_links_testing=FALSE")
    else ()
        message(STATUS "inproc_links_testing=TRUE")
    endif ()

    file(WRITE "${CMAKE_BINARY_DIR}/inproc_only.cpp"
        "#include <mdnspp/inproc/inproc_policy.h>\n\n"
        "#include <chrono>\n\n"
        "static_assert(mdnspp::policy_like<mdnspp::inproc::inproc_policy<std::chrono::steady_clock>>);\n\n"
        "int main() { return 0; }\n")
    add_executable(inproc_only "${CMAKE_BINARY_DIR}/inproc_only.cpp")
    target_link_libraries(inproc_only PRIVATE mdnspp::inproc)
endif ()
