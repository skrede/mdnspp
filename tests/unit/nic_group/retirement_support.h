#ifndef HPP_GUARD_MDNSPP_NIC_GROUP_RETIREMENT_SUPPORT_H
#define HPP_GUARD_MDNSPP_NIC_GROUP_RETIREMENT_SUPPORT_H

#include "mdnspp/service_options.h"

#include <memory>
#include <cstdint>
#include <utility>
#include <string_view>
#include <system_error>

inline mdnspp::service_options holding(std::shared_ptr<int32_t> token)
{
    mdnspp::service_options opts;
    opts.on_error = [token = std::move(token)](std::error_code, std::string_view) {};
    return opts;
}

#endif
