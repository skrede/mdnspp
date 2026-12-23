#ifndef HPP_GUARD_MDNSPP_DETAIL_DISCOVERY_PACKETS_H
#define HPP_GUARD_MDNSPP_DETAIL_DISCOVERY_PACKETS_H

#include "mdnspp/detail/dns_frame.h"
#include "mdnspp/detail/byte_order.h"
#include "mdnspp/detail/origin_quota.h"
#include "mdnspp/detail/type_collector.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/callback_types.h"

#include <span>
#include <memory>
#include <vector>
#include <cstddef>
#include <utility>
#include <variant>
#include <iterator>
#include <algorithm>

namespace mdnspp::detail {

// Records in query packets (QR=0) are known-answer lists or probe proposals, not answers
// (RFC 6762 section 7.1, section 8.2).
inline bool is_response_packet(std::span<const std::byte> data)
{
    return data.size() >= 12 && (read_u16_be(data.data() + 2) & 0x8000);
}

inline std::vector<mdns_record_variant> collect_records(std::span<const std::byte> data, const endpoint &sender)
{
    std::vector<mdns_record_variant> batch;
    walk_dns_frame(data, sender,
        [&batch](mdns_record_variant rec)
        {
            batch.push_back(std::move(rec));
        });
    return batch;
}

inline bool any_record_named(const std::vector<mdns_record_variant> &batch, const dns_name &name)
{
    return std::any_of(batch.begin(), batch.end(),
        [&name](const mdns_record_variant &rec)
        {
            return std::visit([&name](const auto &r)
            {
                return r.name == name;
            }, rec);
        });
}

inline void append_relevant(const endpoint &sender, std::vector<mdns_record_variant> batch, record_callback &on_record,
                            std::vector<mdns_record_variant> &results, const std::weak_ptr<bool> &alive)
{
    if(on_record)
    {
        for(const auto &rec : batch)
        {
            on_record(sender, rec);
            if(alive.expired())
                return;
        }
    }
    results.insert(results.end(), std::make_move_iterator(batch.begin()), std::make_move_iterator(batch.end()));
}

// on_record may destroy the owner; nothing is touched once alive has expired.
inline bool append_admitted(const endpoint &sender, std::vector<mdns_record_variant> &batch,
                            record_callback &on_record, std::vector<mdns_record_variant> &results,
                            origin_quota &quota, const std::weak_ptr<bool> &alive)
{
    bool collected = false;
    for(auto &rec : batch)
    {
        if(!quota.admits(sender.address))
            break;
        if(on_record)
        {
            on_record(sender, rec);
            if(alive.expired())
                return false;
        }
        results.push_back(std::move(rec));
        quota.take(sender.address);
        collected = true;
    }
    return collected;
}

inline bool collect_discovered(const endpoint &sender, std::span<const std::byte> data, const dns_name &type,
                               record_callback &on_record, std::vector<mdns_record_variant> &results,
                               origin_quota &quota, const std::weak_ptr<bool> &alive)
{
    if(!is_response_packet(data))
        return false;
    auto batch = collect_records(data, sender);
    return any_record_named(batch, type) && append_admitted(sender, batch, on_record, results, quota, alive);
}

template <typename Session>
bool collect_browsed(const endpoint &sender, std::span<const std::byte> data, Session &session,
                     record_callback &on_record, std::vector<mdns_record_variant> &results,
                     const std::weak_ptr<bool> &alive)
{
    if(!is_response_packet(data))
        return false;
    auto admitted = session.admit(collect_records(data, sender), sender.address);
    if(admitted.empty())
        return false;
    append_relevant(sender, std::move(admitted), on_record, results, alive);
    return true;
}

inline bool collect_enumerated(const endpoint &sender, std::span<const std::byte> data, type_collector &types)
{
    if(!is_response_packet(data))
        return false;
    bool found = false;
    walk_dns_frame(data, sender, [&types, &found, &sender](const mdns_record_variant &rec)
    {
        if(types.add(rec, sender.address))
            found = true;
    });
    return found;
}

}

#endif
