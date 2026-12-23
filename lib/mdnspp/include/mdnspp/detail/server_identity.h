#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_IDENTITY_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_IDENTITY_H

#include "mdnspp/detail/owner_name.h"
#include "mdnspp/detail/server_context.h"
#include "mdnspp/detail/server_records.h"
#include "mdnspp/detail/subtype_labels.h"
#include "mdnspp/detail/response_packer.h"
#include "mdnspp/detail/dns_service_records.h"

#include "mdnspp/policy.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <vector>
#include <utility>
#include <iterator>
#include <algorithm>
#include <string_view>

namespace mdnspp::detail {

// The meta PTR is left out: it is shared by every instance of the type, and stop() does not withdraw it either.
inline std::vector<server_record> identity_records(const service_info &info, const service_options &opts)
{
    const service_wire_records w = encode_service_records(info);
    if(!w.valid)
        return {};
    std::vector<server_record> records = service_records(w, opts);
    if(opts.announce_subtypes)
        add_subtype_records(records, info, opts);
    return records;
}

inline bool survives(const server_record &record, const std::vector<server_record> &next)
{
    return std::ranges::any_of(next, [&](const server_record &candidate)
    {
        if(candidate.rtype != record.rtype || !same_name_bytes(candidate.owner, record.owner))
            return false;
        return !record.shared || same_name_bytes(candidate.rdata, record.rdata);
    });
}

// RFC 6762 sections 8.4 and 10.1: a shared record that goes away must be withdrawn; a unique record whose data
// merely changes under the same name and type is replaced by the cache-flush bit of its next announcement.
inline std::vector<server_record> vanished_records(const std::vector<server_record> &announced,
                                                   const std::vector<server_record> &next)
{
    std::vector<server_record> gone;
    std::ranges::copy_if(announced, std::back_inserter(gone),
                         [&](const server_record &record) { return !survives(record, next); });
    return gone;
}

inline packed_response withdrawal_packets(std::vector<server_record> records)
{
    for(server_record &record : records)
        record.ttl = 0;
    response_header_options hdr;
    hdr.cache_flush = false;
    return pack_burst(records, {}, hdr);
}

template <policy_like P>
void send_withdrawal(server_context<P> &ctx, const std::vector<server_record> &records, std::string_view context)
{
    const packed_response withdrawal = withdrawal_packets(records);
    for(const auto &packet : withdrawal.packets)
        ctx.send_to(response_mode::multicast, {}, packet, context);
    for(const server_record &record : records)
        ctx.multicasts.erase(record);
    ctx.report_oversize(withdrawal.oversize);
}

inline bool identity_renamed(const service_info &current, const service_info &next)
{
    if(current.service_name != next.service_name || current.service_type != next.service_type
       || !std::ranges::is_permutation(current.subtypes, next.subtypes, same_subtype))
        return true;
    if(owns_host(current) && owns_host(next))
        return current.hostname != next.hostname;
    return owns_host(next) && !owns_host(current);
}

template <policy_like P>
void forget_announced(server_context<P> &ctx, const std::vector<server_record> &gone)
{
    for(const server_record &record : gone)
        ctx.multicasts.erase(record);
    std::erase_if(ctx.announced, [&](const server_record &record)
    {
        return std::ranges::find(gone, record) != gone.end();
    });
}

template <policy_like P>
void withdraw_vanished(server_context<P> &ctx, const service_info &next)
{
    const auto gone = vanished_records(ctx.announced, identity_records(next, ctx.opts));
    if(gone.empty())
        return;
    send_withdrawal(ctx, gone, "identity goodbye");
    forget_announced(ctx, gone);
}

// The winner of an instance name holds a PTR record identical to ours, and possibly the same TXT record, so a goodbye
// (RFC 6762 section 10.1) would withdraw the winner's records from every cache. A lost hostname withdraws only our own
// addresses.
template <policy_like P>
void leave_lost_name(server_context<P> &ctx, conflict_owner owner, const service_info &next)
{
    if(owner == conflict_owner::hostname)
        withdraw_vanished(ctx, next);
    else
        forget_announced(ctx, vanished_records(ctx.announced, identity_records(next, ctx.opts)));
}

// A group rename reaches a server that may have moved on since it was posted; only a server that still holds the
// old name follows it.
template <policy_like P>
bool adopt_group_rename(server_context<P> &ctx, conflict_owner owner, const dns_name &old, const dns_name &next)
{
    if(ctx.stopped() || owner_name(ctx.info, owner) != old)
        return false;
    service_info moved = ctx.info;
    owner_name(moved, owner) = next;
    leave_lost_name(ctx, owner, moved);
    ctx.info = std::move(moved);
    return true;
}

}

#endif
