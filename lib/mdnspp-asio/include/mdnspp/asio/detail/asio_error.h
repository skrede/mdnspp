#ifndef HPP_GUARD_MDNSPP_ASIO_DETAIL_ASIO_ERROR_H
#define HPP_GUARD_MDNSPP_ASIO_DETAIL_ASIO_ERROR_H

#include <asio.hpp>

#include <system_error>

namespace mdnspp::detail {

// Some asio releases map their system category to no std::errc condition, while its values are the native error
// values of std::system_category() on every platform.
inline std::error_code from_asio(std::error_code ec) noexcept
{
    if(ec == asio::error::operation_aborted)
        return std::make_error_code(std::errc::operation_canceled);
    if(ec == asio::error::bad_descriptor)
        return std::make_error_code(std::errc::bad_file_descriptor);
    if(ec.category() == asio::error::get_system_category())
        return std::error_code(ec.value(), std::system_category());
    return ec;
}

}

#endif
