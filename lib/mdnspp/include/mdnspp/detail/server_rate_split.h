#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_RATE_SPLIT_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_RATE_SPLIT_H

#include "mdnspp/detail/server_records.h"
#include "mdnspp/detail/server_qu_split.h"
#include "mdnspp/detail/server_answer_plan.h"

#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <vector>
#include <optional>
#include <algorithm>

namespace mdnspp::detail {

template <typename TimePoint>
struct rate_split
{
    rate_split()
        : ready()
        , limited()
        , due()
    {
    }

    answer_plan ready;
    answer_plan limited;
    std::optional<TimePoint> due;
};

// A unique RRset may go out only when its most recently multicast member may: its members are never sent apart.
template <typename History>
std::optional<typename History::time_point> eligible_set_at(const std::vector<server_record> &records,
                                                            const History &history, bool probe_defense)
{
    std::optional<typename History::time_point> latest;
    for(const server_record &record : records)
    {
        const auto at = history.eligible_at(record, probe_defense);
        if(at && (!latest || *latest < *at))
            latest = at;
    }
    return latest;
}

template <typename History, typename TimePoint>
rate_split<TimePoint> split_by_eligibility(const answer_plan &plan, const History &history, TimePoint now,
                                           bool probe_defense, const service_info &info,
                                           const service_options &opts)
{
    rate_split<TimePoint> split;
    for(const answer_plan &part : rrset_plans(plan))
    {
        const auto at = eligible_set_at(planned_records(info, part, opts), history, probe_defense);
        if(!at || *at <= now)
        {
            split.ready.merge(part);
            continue;
        }
        split.limited.merge(part);
        split.due = split.due ? std::min(*split.due, *at) : *at;
    }
    return split;
}

}

#endif
