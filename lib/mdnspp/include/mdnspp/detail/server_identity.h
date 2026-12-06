#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_IDENTITY_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_IDENTITY_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/owner_name.h"
#include "mdnspp/detail/dns_response.h"
#include "mdnspp/detail/server_context.h"
#include "mdnspp/detail/server_own_history.h"
#include "mdnspp/detail/dns_service_records.h"
#include "mdnspp/detail/server_meta_response.h"

#include "mdnspp/policy.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <vector>
#include <cstddef>
#include <utility>
#include <iterator>
#include <algorithm>

namespace mdnspp::detail {

inline bool same_name_bytes(const std::vector<std::byte> &a, const std::vector<std::byte> &b)
{
    return std::ranges::equal(a, b, [](std::byte x, std::byte y)
    {
        return dns_name::ascii_fold(static_cast<char>(x)) == dns_name::ascii_fold(static_cast<char>(y));
    });
}

inline void add_subtype_records(std::vector<announced_record> &records, const service_info &info,
                                const service_wire_records &w)
{
    for(const auto &label : info.subtypes)
    {
        auto owner = encode_dns_name(subtype_owner_name(label, info));
        if(owner.has_value())
            records.push_back(announced_record{std::move(*owner), dns_type::ptr, w.rdata_ptr, true});
    }
}

// The meta PTR is left out: it is shared by every instance of the type, and stop() does not withdraw it either.
inline std::vector<announced_record> identity_records(const service_info &info, const service_options &opts)
{
    const service_wire_records w = encode_service_records(info);
    if(!w.valid)
        return {};
    std::vector<announced_record> records{
        {w.name_service_type, dns_type::ptr, w.rdata_ptr, true},
        {w.name_service_name, dns_type::srv, w.rdata_srv, false},
        {w.name_service_name, dns_type::txt, w.rdata_txt, false}};
    if(!w.rdata_a.empty())
        records.push_back({w.name_hostname, dns_type::a, w.rdata_a, false});
    if(!w.rdata_aaaa.empty())
        records.push_back({w.name_hostname, dns_type::aaaa, w.rdata_aaaa, false});
    if(opts.announce_subtypes)
        add_subtype_records(records, info, w);
    return records;
}

inline bool survives(const announced_record &record, const std::vector<announced_record> &next)
{
    return std::ranges::any_of(next, [&](const announced_record &candidate)
    {
        if(candidate.rtype != record.rtype || !same_name_bytes(candidate.owner, record.owner))
            return false;
        return !record.shared || same_name_bytes(candidate.rdata, record.rdata);
    });
}

// RFC 6762 sections 8.4 and 10.1: a shared record that goes away must be withdrawn; a unique record whose data
// merely changes under the same name and type is replaced by the cache-flush bit of its next announcement.
inline std::vector<announced_record> vanished_records(const std::vector<announced_record> &announced,
                                                      const std::vector<announced_record> &next)
{
    std::vector<announced_record> gone;
    std::ranges::copy_if(announced, std::back_inserter(gone),
                         [&](const announced_record &record) { return !survives(record, next); });
    return gone;
}

inline std::vector<std::byte> build_withdrawal(const std::vector<announced_record> &records)
{
    if(records.empty())
        return {};
    response_section answers;
    for(const auto &record : records)
        answers.add(record.owner, record.rtype, 0, record.rdata);
    return assemble_response(answers, response_section{});
}

inline bool identity_renamed(const service_info &current, const service_info &next)
{
    if(current.service_name != next.service_name || current.service_type != next.service_type
       || !std::ranges::is_permutation(current.subtypes, next.subtypes))
        return true;
    if(owns_host(current) && owns_host(next))
        return current.hostname != next.hostname;
    return owns_host(next) && !owns_host(current);
}

template <policy_like P>
void withdraw_vanished(server_context<P> &ctx, const service_info &next)
{
    const auto gone = vanished_records(ctx.announced, identity_records(next, ctx.opts));
    const auto packet = build_withdrawal(gone);
    if(packet.empty())
        return;
    ctx.send_to(response_mode::multicast, {}, packet, "identity goodbye");
    std::erase_if(ctx.announced, [&](const announced_record &record)
    {
        return std::ranges::find(gone, record) != gone.end();
    });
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
    withdraw_vanished(ctx, moved);
    ctx.info = std::move(moved);
    return true;
}

}

#endif
