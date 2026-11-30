#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECEIVER_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECEIVER_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_frame.h"
#include "mdnspp/detail/monitor_touched.h"
#include "mdnspp/detail/monitor_schedule.h"
#include "mdnspp/detail/monitor_reconciler.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/record_cache.h"

#include <span>
#include <cstddef>
#include <utility>
#include <variant>
#include <type_traits>

namespace mdnspp::detail {

// Only PTR records of watched types, SRV and TXT records of tracked instances and address records of
// known hostnames are cached and processed; everything else is dropped.
template <typename Clock>
class monitor_receiver
{
public:
    monitor_receiver(record_cache<Clock> &cache, const monitor_schedule<Clock> &schedule,
                     monitor_reconciler<Clock> &reconciler)
        : m_cache(cache)
        , m_schedule(schedule)
        , m_reconciler(reconciler)
    {
    }

    // Only responses (QR=1) are consumed: records in queries are known-answer lists of other queriers
    // (RFC 6762 section 7.1) or probe proposals, which must not be cached (section 8.2). Responses carry
    // answers in the Answer and Additional sections only, so their Authority section is ignored too.
    bool handle_packet(const endpoint &sender, std::span<std::byte> data)
    {
        touched_instances touched;
        walk_dns_frame(data, sender, [&](mdns_record_variant rec, const dns_frame_header &header, dns_section section)
        {
            if(!header.is_response() || section == dns_section::authority || !is_relevant(rec))
                return;
            m_cache.insert(rec, sender);
            touch_inserted(touched, rec, m_reconciler.lookup());
        });
        if(touched.empty())
            return false;
        m_reconciler.reconcile(touched);
        return true;
    }

private:
    record_cache<Clock> &m_cache;
    const monitor_schedule<Clock> &m_schedule;
    monitor_reconciler<Clock> &m_reconciler;

    bool is_relevant(const mdns_record_variant &rec) const
    {
        return std::visit([this](const auto &r) -> bool
        {
            using T = std::remove_cvref_t<decltype(r)>;

            if constexpr (std::is_same_v<T, record_ptr>)
                return m_schedule.watching(r.name);
            else if constexpr (std::is_same_v<T, record_srv> || std::is_same_v<T, record_txt>)
                return m_reconciler.tracks(r.name);
            else if constexpr (std::is_same_v<T, record_a> || std::is_same_v<T, record_aaaa>)
                return !m_reconciler.lookup().instances_targeting(r.name).empty();
            else
                return false;
        }, rec);
    }
};

}

#endif
