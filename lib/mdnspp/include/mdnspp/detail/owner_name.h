#ifndef HPP_GUARD_MDNSPP_DETAIL_OWNER_NAME_H
#define HPP_GUARD_MDNSPP_DETAIL_OWNER_NAME_H

#include "mdnspp/detail/dns_enums.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/service_info.h"

namespace mdnspp::detail {

inline const dns_name &owner_name(const service_info &info, conflict_owner owner) noexcept
{
    return owner == conflict_owner::hostname ? info.hostname : info.service_name;
}

inline dns_name &owner_name(service_info &info, conflict_owner owner) noexcept
{
    return owner == conflict_owner::hostname ? info.hostname : info.service_name;
}

}

#endif
