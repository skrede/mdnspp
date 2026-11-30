#ifndef HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_NEEDS_H
#define HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_NEEDS_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/monitor_transitions.h"

#include "mdnspp/dns_name.h"

#include <vector>
#include <compare>

namespace mdnspp::detail {

struct question_key
{
    dns_name name;
    dns_type type;

    bool operator==(const question_key &other) const = default;
    std::weak_ordering operator<=>(const question_key &other) const = default;
};

// RFC 6763 section 6: every instance has a TXT record, so a missing one is asked for like a missing SRV.
inline std::vector<question_key> follow_up_needs(const dns_name &instance, const derived_instance &derived)
{
    std::vector<question_key> needs;
    if(!derived.service)
        needs.push_back({instance, dns_type::srv});
    if(!derived.txt_present)
        needs.push_back({instance, dns_type::txt});
    if(derived.service && !has_address(*derived.service))
    {
        needs.push_back({derived.service->hostname, dns_type::a});
        needs.push_back({derived.service->hostname, dns_type::aaaa});
    }
    return needs;
}

}

#endif
