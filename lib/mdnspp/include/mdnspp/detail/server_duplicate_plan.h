#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_DUPLICATE_PLAN_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_DUPLICATE_PLAN_H

#include "mdnspp/detail/server_context.h"
#include "mdnspp/detail/server_records.h"
#include "mdnspp/detail/response_packer.h"
#include "mdnspp/detail/server_own_rdata.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/server_known_answer.h"
#include "mdnspp/detail/duplicate_answer_suppression.h"

#include "mdnspp/policy.h"
#include "mdnspp/records.h"

#include <vector>
#include <cstdint>
#include <utility>
#include <variant>

namespace mdnspp::detail {

template <policy_like P>
std::vector<mdns_record_variant> sendable_records(const server_context<P> &ctx)
{
    std::vector<server_record> candidates = service_records(ctx.info, ctx.opts);
    add_enumeration_record(candidates, ctx.info, ctx.opts);
    add_subtype_records(candidates, ctx.info, ctx.opts);

    std::vector<mdns_record_variant> records;
    const packed_response all = pack_burst(candidates, {}, response_header_options{});
    for(const auto &packet : all.packets)
    {
        for(auto &rec : parse_answer_records(packet))
            records.push_back(std::move(rec));
    }
    return records;
}

// RFC 6762 section 7.4: a record type another responder multicast with a TTL at least ours is dropped.
template <policy_like P>
void apply_duplicate_suppression(const server_context<P> &ctx, const duplicate_suppression_state &seen,
                                 answer_plan &plan)
{
    if(seen.empty())
        return;

    suppression_mask mask;
    for(const auto &rec : sendable_records(ctx))
    {
        uint32_t our_ttl = std::visit([](const auto &r) { return r.ttl; }, rec);
        if(seen.is_suppressed(rec, our_ttl))
            mark_suppressed_record(mask, rec, ctx.info);
    }
    settle_address_suppression(mask, encode_own_rdata(ctx.info).addresses);
    apply_suppression(plan, mask);
}

}

#endif
