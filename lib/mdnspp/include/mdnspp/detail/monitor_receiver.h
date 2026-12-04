#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECEIVER_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECEIVER_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_frame.h"
#include "mdnspp/detail/host_addresses.h"
#include "mdnspp/detail/monitor_touched.h"
#include "mdnspp/detail/monitor_reconciler.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/record_cache.h"

#include <span>
#include <memory>
#include <vector>
#include <cstddef>
#include <utility>
#include <variant>
#include <algorithm>

namespace mdnspp::detail {

// Every response record is cached within the cache bound; only watched types and queried instances produce events.
template <typename Clock>
class monitor_receiver
{
public:
    monitor_receiver(record_cache<Clock> &cache, monitor_reconciler<Clock> &reconciler,
                     const std::shared_ptr<bool> &alive)
        : m_cache(cache)
        , m_reconciler(reconciler)
        , m_alive(alive)
    {
    }

    // Only responses (QR=1) are consumed: records in queries are known-answer lists of other queriers
    // (RFC 6762 section 7.1) or probe proposals, which must not be cached (section 8.2). Responses carry
    // answers in the Answer and Additional sections only, so their Authority section is ignored too.
    bool handle_packet(const endpoint &sender, std::span<std::byte> data)
    {
        return handle_records(sender, response_records(sender, data));
    }

    // Goodbyes are inserted after the positive records, so a goodbye wins over its own record in any packet order.
    bool handle_records(const endpoint &sender, std::vector<mdns_record_variant> records)
    {
        std::ranges::stable_partition(records, [](const mdns_record_variant &rec) { return !goodbye(rec); });
        auto before = snapshot_hosts(records, m_reconciler.lookup());
        if(!insert_all(records, sender))
            return false;
        touched_instances touched(sender.address);
        for(const mdns_record_variant &rec : records)
            touch_inserted(touched, rec);
        touch_changed_hosts(touched, before, m_reconciler.lookup());
        if(touched.empty())
            return false;
        m_reconciler.reconcile(touched);
        return true;
    }

private:
    record_cache<Clock> &m_cache;
    monitor_reconciler<Clock> &m_reconciler;
    const std::shared_ptr<bool> &m_alive;

    bool insert_all(const std::vector<mdns_record_variant> &records, const endpoint &sender)
    {
        const std::weak_ptr<bool> guard = m_alive;
        for(const mdns_record_variant &rec : records)
        {
            m_cache.insert(rec, sender);
            if(guard.expired())
                return false;
        }
        return true;
    }

    static std::vector<mdns_record_variant> response_records(const endpoint &sender, std::span<std::byte> data)
    {
        std::vector<mdns_record_variant> records;
        walk_dns_frame(data, sender, [&](mdns_record_variant rec, const dns_frame_header &header, dns_section section)
        {
            if(header.is_response() && section != dns_section::authority)
                records.push_back(std::move(rec));
        });
        return records;
    }

    static bool goodbye(const mdns_record_variant &rec)
    {
        return std::visit([](const auto &r) { return r.ttl == 0; }, rec);
    }
};

}

#endif
