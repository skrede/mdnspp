#ifndef HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_ERRORS_H
#define HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_ERRORS_H

#include <vector>
#include <string_view>
#include <system_error>

namespace mdnspp::detail {

// Collected while the group's lock is held and reported after it is released. The contexts are string literals.
struct nic_group_error
{
    std::error_code ec;
    std::string_view context;
};

using nic_group_errors = std::vector<nic_group_error>;

}

#endif
