#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECONFIRM_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECONFIRM_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/monitor_lookup.h"
#include "mdnspp/detail/monitor_queries.h"
#include "mdnspp/detail/monitor_touched.h"
#include "mdnspp/detail/monitor_schedule.h"
#include "mdnspp/detail/record_cache_access.h"
#include "mdnspp/detail/monitor_reconfirm_table.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/record_cache.h"
#include "mdnspp/monitor_options.h"

#include <vector>
#include <cstddef>
#include <utility>
#include <variant>

namespace mdnspp::detail {

template <typename Clock>
class monitor_reconfirm
{
public:
    using send_callback = move_only_function<void(std::vector<std::vector<std::byte>>)>;

    monitor_reconfirm(record_cache<Clock> &cache, const monitor_schedule<Clock> &schedule,
                      const monitor_options &opts, const mdns_options &mdns_opts, send_callback send_cb)
        : m_cache(cache)
        , m_opts(opts)
        , m_mdns_opts(mdns_opts)
        , m_send_cb(std::move(send_cb))
        , m_lookup(cache, schedule)
        , m_table()
    {
    }

    void after_reconcile(const instance_touch &touch, const dns_name &type, const derived_instance &derived,
                         bool was_visible)
    {
        if(starts(touch, derived, was_visible))
            m_table.start(touch.instance, type, Clock::now());
        else if(touch.ptr_answered || derived.service || !derived.ptr_present)
            m_table.cancel(touch.instance);
    }

    void drop_type(const dns_name &type) { m_table.cancel_type(type); }

    void on_sweep()
    {
        auto now = Clock::now();
        for(const auto &type : m_table.take_due_queries(now))
            send_query(type);
        for(const auto &[instance, type] : m_table.take_failed(now))
            flush_unanswered(instance, type);
    }

private:
    record_cache<Clock> &m_cache;
    const monitor_options &m_opts;
    const mdns_options &m_mdns_opts;
    send_callback m_send_cb;
    monitor_lookup<Clock> m_lookup;
    monitor_reconfirm_table<Clock> m_table;

    bool starts(const instance_touch &touch, const derived_instance &derived, bool was_visible) const
    {
        return was_visible && touch.srv_expired && !touch.srv_goodbye && derived.ptr_present && !derived.service
            && monitor_schedule<Clock>::refreshes(m_opts.mode);
    }

    void send_query(const dns_name &type)
    {
        auto packets = build_ptr_query(type, m_cache.find(type, dns_type::ptr), m_mdns_opts, m_table.disputed(type));
        if(!packets.empty())
            m_send_cb(std::move(packets));
    }

    // The cache is read again because the record may have come back while the reconfirm ran.
    void flush_unanswered(const dns_name &instance, const dns_name &type)
    {
        if(!m_lookup.records(instance, dns_type::srv).empty())
            return;
        for(const auto &cached : m_lookup.records(type, dns_type::ptr))
        {
            const auto *ptr = std::get_if<record_ptr>(&cached.entry.record);
            if(ptr && ptr->ptr_name == instance)
                record_cache_access<Clock>::remove(m_cache, cached.entry.record);
        }
    }
};

}

#endif
