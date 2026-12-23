if (MDNSPP_CMAKE_FETCH_DEPS)
    FetchContent_Declare(
        asio
        GIT_REPOSITORY https://github.com/chriskohlhoff/asio.git
        GIT_TAG 03cf5f86a780dd102f1cdd3a59d1244d12143e46 # asio-1-38-0
    )
    FetchContent_MakeAvailable(asio)
    add_library(mdnspp_asio_dep INTERFACE)
    # asio/include is a symlink to this directory, which git on Windows checks out as a text file.
    target_include_directories(mdnspp_asio_dep SYSTEM INTERFACE
        $<BUILD_INTERFACE:${asio_SOURCE_DIR}/include>
    )
elseif (asio_SOURCE_DIR)
    # asio 1.38.0 moved its headers from asio/include to include.
    if (EXISTS "${asio_SOURCE_DIR}/include/asio.hpp")
        set(mdnspp_asio_include "${asio_SOURCE_DIR}/include")
    elseif (EXISTS "${asio_SOURCE_DIR}/asio/include/asio.hpp")
        set(mdnspp_asio_include "${asio_SOURCE_DIR}/asio/include")
    else ()
        message(FATAL_ERROR
            "asio.hpp not found under asio_SOURCE_DIR (${asio_SOURCE_DIR}): "
            "neither include/ nor asio/include/ contains it.")
    endif ()
    add_library(mdnspp_asio_dep INTERFACE)
    target_include_directories(mdnspp_asio_dep SYSTEM INTERFACE
        $<BUILD_INTERFACE:${mdnspp_asio_include}>
    )
else ()
    find_package(asio CONFIG QUIET)
    if (asio_FOUND AND TARGET asio::asio)
        add_library(mdnspp_asio_dep INTERFACE)
        target_link_libraries(mdnspp_asio_dep INTERFACE asio::asio)
    else ()
        find_package(PkgConfig QUIET)
        if (PkgConfig_FOUND)
            pkg_check_modules(asio_pc QUIET IMPORTED_TARGET asio)
        endif ()
        if (TARGET PkgConfig::asio_pc)
            add_library(mdnspp_asio_dep INTERFACE)
            target_link_libraries(mdnspp_asio_dep INTERFACE PkgConfig::asio_pc)
        else ()
            find_path(ASIO_INCLUDE_DIR
                NAMES asio.hpp
            )
            if (ASIO_INCLUDE_DIR)
                add_library(mdnspp_asio_dep INTERFACE)
                target_include_directories(mdnspp_asio_dep SYSTEM INTERFACE
                    ${ASIO_INCLUDE_DIR}
                )
            else ()
                message(FATAL_ERROR
                    "asio not found. Install asio (system package, vcpkg, conan, "
                    "etc.) or set MDNSPP_CMAKE_FETCH_DEPS=ON to fetch it via "
                    "CMake FetchContent.")
            endif ()
        endif ()
    endif ()
endif ()

set(INCLUDE_DIRECTORY include)

set(PUBLIC_HEADERS
    ${INCLUDE_DIRECTORY}/mdnspp/asio/asio_timer.h
    ${INCLUDE_DIRECTORY}/mdnspp/asio/asio_policy.h
    ${INCLUDE_DIRECTORY}/mdnspp/asio/asio_socket.h
    ${INCLUDE_DIRECTORY}/mdnspp/asio/async_query.h
    ${INCLUDE_DIRECTORY}/mdnspp/asio/async_start.h
    ${INCLUDE_DIRECTORY}/mdnspp/asio/async_observe.h
    ${INCLUDE_DIRECTORY}/mdnspp/asio/async_discover.h
    ${INCLUDE_DIRECTORY}/mdnspp/asio/asio_completion.h
)

add_library(mdnspp_asio INTERFACE)
add_library(mdnspp::asio ALIAS mdnspp_asio)
set_target_properties(mdnspp_asio PROPERTIES EXPORT_NAME asio)

target_compile_features(mdnspp_asio INTERFACE cxx_std_20)

target_include_directories(mdnspp_asio INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/${INCLUDE_DIRECTORY}>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

target_link_libraries(mdnspp_asio INTERFACE
    mdnspp::mdnspp
    $<BUILD_INTERFACE:mdnspp_asio_dep>
)
target_compile_definitions(mdnspp_asio INTERFACE
    MDNSPP_ENABLE_ASIO_POLICY
    $<$<PLATFORM_ID:Windows>:_WIN32_WINNT=0x0601>
)

install(FILES ${PUBLIC_HEADERS}
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/mdnspp/asio
)

install(DIRECTORY ${INCLUDE_DIRECTORY}/mdnspp/asio/detail/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/mdnspp/asio/detail
)

install(FILES
    ${CMAKE_CURRENT_SOURCE_DIR}/${INCLUDE_DIRECTORY}/mdnspp/asio.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/mdnspp
)

install(TARGETS mdnspp_asio EXPORT mdnsppTargets)
