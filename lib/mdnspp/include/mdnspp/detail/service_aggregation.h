#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVICE_AGGREGATION_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVICE_AGGREGATION_H

#include "mdnspp/detail/span_lookup.h"
#include "mdnspp/detail/service_view.h"

#include "mdnspp/records.h"
#include "mdnspp/resolved_service.h"

#include <span>
#include <vector>
#include <utility>

namespace mdnspp::detail {

inline std::vector<resolved_service> aggregate_lookup(const span_lookup &lookup)
{
    auto find = [&lookup](const dns_name &name, dns_type type) { return lookup.find(name, type); };

    std::vector<resolved_service> services;
    for (const auto &instance : lookup.instances())
    {
        auto txt = picked_txt(instance, find);
        if (auto service = service_from(instance, find, txt))
            services.push_back(std::move(*service));
        else
            services.push_back(partial_from(instance, txt));
    }
    return services;
}

}

namespace mdnspp {

inline std::vector<resolved_service> aggregate(std::span<const mdns_record_variant> records)
{
    return detail::aggregate_lookup(detail::span_lookup{records});
}

}

#endif
