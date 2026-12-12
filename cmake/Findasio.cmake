find_package(asio CONFIG QUIET)
if (TARGET asio::asio)
    set(asio_FOUND TRUE)
    return()
endif ()

find_package(PkgConfig QUIET)
if (PkgConfig_FOUND)
    pkg_check_modules(_asio_pc QUIET asio)
endif ()
find_path(asio_INCLUDE_DIR NAMES asio.hpp HINTS ${_asio_pc_INCLUDE_DIRS})
mark_as_advanced(asio_INCLUDE_DIR)

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(asio
    REQUIRED_VARS asio_INCLUDE_DIR
    FAIL_MESSAGE "asio was not found. Install asio (system package, vcpkg, conan) or set asio_ROOT to a directory that contains include/asio.hpp."
)

if (asio_FOUND AND NOT TARGET asio::asio)
    add_library(asio::asio INTERFACE IMPORTED)
    target_include_directories(asio::asio INTERFACE "${asio_INCLUDE_DIR}")
endif ()
