#ifndef HPP_GUARD_MDNSPP_CONFLICT_INFO_H
#define HPP_GUARD_MDNSPP_CONFLICT_INFO_H

#include "mdnspp/detail/dns_enums.h"

#include <cstdint>
#include <string_view>

namespace mdnspp {

struct conflict_info
{
    std::string_view name;
    conflict_owner owner;
    uint32_t attempt;
    conflict_type type;
};

}

#endif
