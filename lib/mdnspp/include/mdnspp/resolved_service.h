#ifndef HPP_GUARD_MDNSPP_RESOLVED_SERVICE_H
#define HPP_GUARD_MDNSPP_RESOLVED_SERVICE_H

#include "mdnspp/records.h"

#include "mdnspp/detail/resolved_service_type.h"

#include <span>
#include <vector>

namespace mdnspp {

inline std::vector<resolved_service> aggregate(std::span<const mdns_record_variant> records);

inline std::vector<resolved_service> aggregate(const std::vector<mdns_record_variant> &records)
{
    return aggregate(std::span<const mdns_record_variant>{records});
}

}

#include "mdnspp/detail/service_aggregation.h"

#endif
