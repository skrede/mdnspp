#ifndef HPP_GUARD_MDNSPP_DETAIL_BROWSE_SCOPE_H
#define HPP_GUARD_MDNSPP_DETAIL_BROWSE_SCOPE_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/span_lookup.h"
#include "mdnspp/detail/name_validation.h"
#include "mdnspp/detail/service_aggregation.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/resolved_service.h"

#include <set>
#include <span>
#include <vector>
#include <variant>
#include <algorithm>

namespace mdnspp::detail {

inline bool typed_by(const dns_name &instance, const dns_name &type)
{
    auto own = service_type_of(instance);
    return own && *own == type;
}

inline std::set<dns_name> ptr_targets(const span_lookup &lookup, const dns_name &type)
{
    std::set<dns_name> targets;
    for(const auto &cached : lookup.find(type, dns_type::ptr))
        targets.insert(std::get<record_ptr>(cached.entry.record).ptr_name);
    return targets;
}

// An instance name is <Instance>.<Service>.<Domain> (RFC 6763 section 4), so an instance no PTR names still belongs to
// the browse when the labels after its first are the browsed name.
inline std::vector<dns_name> scoped_instances(const span_lookup &lookup, const dns_name &type)
{
    auto named = ptr_targets(lookup, type);
    std::vector<dns_name> scoped;
    for(const auto &instance : lookup.instances())
    {
        if(named.contains(instance) || typed_by(instance, type))
            scoped.push_back(instance);
    }
    return scoped;
}

inline std::vector<resolved_service> browse_results(std::span<const mdns_record_variant> records,
                                                    const dns_name &type)
{
    span_lookup lookup{records};
    auto instances = scoped_instances(lookup, type);
    std::set<dns_name> scoped(instances.begin(), instances.end());
    auto services = mdnspp::aggregate(records);
    std::erase_if(services, [&](const resolved_service &service) { return !scoped.contains(service.instance_name); });
    return services;
}

}

#endif
