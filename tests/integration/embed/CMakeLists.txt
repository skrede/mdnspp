cmake_minimum_required(VERSION 3.25)
project(mdnspp_embed_probe LANGUAGES CXX)

if (NOT MDNSPP_SOURCE)
    message(FATAL_ERROR "embed probe: MDNSPP_SOURCE is required")
endif ()

set(MDNSPP_BUILD_TESTS OFF)
set(MDNSPP_BUILD_EXAMPLES OFF)
set(MDNSPP_ENABLE_ASIO_POLICY OFF)
add_subdirectory("${MDNSPP_SOURCE}" mdnspp)

set(problems "")

foreach (variable CMAKE_CXX_STANDARD CMAKE_CXX_EXTENSIONS CMAKE_CXX_STANDARD_REQUIRED
        CMAKE_POSITION_INDEPENDENT_CODE)
    get_directory_property(value DIRECTORY "${MDNSPP_SOURCE}" DEFINITION ${variable})
    if (DEFINED value AND NOT value STREQUAL "")
        string(APPEND problems "${variable} is defined as '${value}'\n")
    endif ()
    unset(value)
endforeach ()

function(require_property target property expected)
    get_target_property(actual ${target} ${property})
    if (NOT "${actual}" STREQUAL "${expected}")
        string(APPEND problems "${target} ${property} is '${actual}', expected ${expected}\n")
        set(problems "${problems}" PARENT_SCOPE)
    endif ()
endfunction()

if (TARGET mdnspp_encrypt)
    require_property(mdnspp_encrypt POSITION_INDEPENDENT_CODE ON)
    require_property(mdnspp_encrypt CXX_EXTENSIONS OFF)
    if (MDNSPP_CMAKE_FETCH_DEPS)
        require_property(sodium POSITION_INDEPENDENT_CODE ON)
    endif ()
endif ()

if (problems)
    message(FATAL_ERROR "embed probe failed:\n${problems}")
endif ()
message(STATUS "embed probe passed")
