#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_QU_SPLIT_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_QU_SPLIT_H

#include "mdnspp/detail/server_nsec.h"
#include "mdnspp/detail/server_records.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/dns_service_records.h"
#include "mdnspp/detail/server_response_aggregation.h"

#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <vector>
#include <utility>
#include <algorithm>

namespace mdnspp::detail {

struct qu_split
{
    answer_plan recent;
    answer_plan rest;
};

inline std::vector<server_record> planned_records(const service_info &info, const answer_plan &plan,
                                                  const service_options &opts)
{
    const service_wire_records w = encode_service_records(info);
    if(!w.valid)
        return {};
    std::vector<server_record> records = pick_answers(service_records(w, opts), plan);
    add_enumeration_answers(records, plan, info, opts);
    add_planned_nsec(records, plan, w, info, opts);
    return records;
}

inline std::vector<answer_plan> rrset_plans(const answer_plan &plan)
{
    static constexpr bool answer_plan::*flags[] = {
        &answer_plan::ptr, &answer_plan::srv, &answer_plan::txt, &answer_plan::a, &answer_plan::aaaa,
        &answer_plan::meta, &answer_plan::nsec_service_name, &answer_plan::nsec_hostname};
    std::vector<answer_plan> parts;
    for(const auto flag : flags)
    {
        if(!(plan.*flag))
            continue;
        answer_plan part;
        part.*flag = true;
        parts.push_back(std::move(part));
    }
    for(const auto &label : plan.subtypes)
    {
        answer_plan part;
        part.add_subtype(label);
        parts.push_back(std::move(part));
    }
    return parts;
}

// RFC 6762 section 5.4: a QU question is answered by unicast for the answer RRsets multicast within the last
// quarter of their TTL; the others are multicast so passive listeners and new joiners see them.
template <typename History, typename TimePoint>
qu_split split_by_history(const answer_plan &plan, const History &history, TimePoint now,
                          const service_info &info, const service_options &opts)
{
    qu_split split;
    for(const answer_plan &part : rrset_plans(plan))
    {
        const std::vector<server_record> records = planned_records(info, part, opts);
        const bool recent = std::ranges::none_of(records, [&](const server_record &record)
        {
            return history.quarter_ttl_elapsed(record, now);
        });
        (recent ? split.recent : split.rest).merge(part);
    }
    return split;
}

}

#endif
