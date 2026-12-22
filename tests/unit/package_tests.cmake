FetchContent_GetProperties(asio)
if (asio_POPULATED)
    set(package_asio_root -DASIO_ROOT=${asio_SOURCE_DIR}/asio)
endif ()

FetchContent_GetProperties(sodium)
if (sodium_POPULATED)
    set(package_sodium_source -DSODIUM_SOURCE_DIR=${sodium_SOURCE_DIR})
endif ()

add_test(NAME package_consumer
    COMMAND ${CMAKE_COMMAND}
        -DSOURCE_DIR=${mdnspp_SOURCE_DIR}
        -DBUILD_DIR=${mdnspp_BINARY_DIR}
        -DPACKAGE_VERSION=${mdnspp_VERSION}
        -DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/package_consumer
        -DCONFIG=$<CONFIG>
        -DGENERATOR=${CMAKE_GENERATOR}
        -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
        -DWITH_ASIO=${MDNSPP_ENABLE_ASIO_POLICY}
        -DWITH_ENCRYPT=${MDNSPP_ENABLE_ENCRYPT}
        -DFETCH_DEPS=${MDNSPP_CMAKE_FETCH_DEPS}
        ${package_asio_root}
        ${package_sodium_source}
        -P ${mdnspp_SOURCE_DIR}/tests/integration/package_check.cmake
)
set_tests_properties(package_consumer PROPERTIES LABELS package TIMEOUT 300)
