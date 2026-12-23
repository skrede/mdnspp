#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECONCILER_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECONCILER_H

#include "mdnspp/detail/monitor_holds.h"
#include "mdnspp/detail/host_addresses.h"
#include "mdnspp/detail/monitor_events.h"
#include "mdnspp/detail/monitor_lookup.h"
#include "mdnspp/detail/locked_snapshot.h"
#include "mdnspp/detail/monitor_endings.h"
#include "mdnspp/detail/monitor_touched.h"
#include "mdnspp/detail/monitor_interest.h"
#include "mdnspp/detail/monitor_schedule.h"
#include "mdnspp/detail/monitor_published.h"
#include "mdnspp/detail/monitor_reconfirm.h"
#include "mdnspp/detail/monitor_follow_ups.h"
#include "mdnspp/detail/monitor_instance_step.h"
#include "mdnspp/detail/monitor_instance_view.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/record_cache.h"
#include "mdnspp/monitor_options.h"
#include "mdnspp/resolved_service.h"

#include <memory>
#include <vector>
#include <utility>

namespace mdnspp::detail {

template <typename Clock>
class monitor_reconciler
{
    template <typename> friend struct monitor_state_access;

public:
    using refresh_callback = typename monitor_instance_step<Clock>::refresh_callback;
    using forget_callback = typename monitor_instance_step<Clock>::forget_callback;
    using ptr_refresh_callback = typename monitor_instance_step<Clock>::ptr_refresh_callback;

    monitor_reconciler(const record_cache<Clock> &cache, const monitor_schedule<Clock> &schedule,
                       monitor_options &opts, monitor_interest &interest, monitor_reconfirm<Clock> &reconfirm,
                       monitor_follow_ups<Clock> &follow_ups, const std::shared_ptr<bool> &alive,
                       refresh_callback refresh_cb, forget_callback forget_cb, ptr_refresh_callback ptr_refresh_cb,
                       forget_callback ptr_forget_cb)
        : m_opts(opts)
        , m_interest(interest)
        , m_reconfirm(reconfirm)
        , m_follow_ups(follow_ups)
        , m_alive(alive)
        , m_refresh_cb(std::move(refresh_cb))
        , m_forget_cb(std::move(forget_cb))
        , m_ptr_refresh_cb(std::move(ptr_refresh_cb))
        , m_ptr_forget_cb(std::move(ptr_forget_cb))
        , m_lookup(cache, schedule)
        , m_published()
        , m_view(m_lookup, m_published, interest)
        , m_holds()
        , m_snapshot()
        , m_step(m_interest, m_holds, m_published, m_lookup, m_reconfirm, m_follow_ups, m_view, m_refresh_cb,
                 m_forget_cb, m_ptr_refresh_cb, m_ptr_forget_cb)
    {
    }

    void reconcile(const touched_instances &touched)
    {
        std::vector<monitor_event> events;
        settle(touched, events);
        commit(std::move(events));
    }

    void expire(const std::vector<cache_entry> &expired)
    {
        reconcile(touch_expired_all(expired, m_lookup));
    }

    void adopt_type(const dns_name &type)
    {
        touched_instances touched;
        for(const auto &instance : m_lookup.instances_under(type))
            touched.touch(instance);
        if(!touched.empty())
            reconcile(touched);
    }

    void adopt_instance(const dns_name &instance, const dns_name &type)
    {
        m_interest.add(instance, type);
        touched_instances touched;
        touched.touch(instance);
        reconcile(touched);
    }

    void lose_unconfirmed(const dns_name &instance)
    {
        std::vector<monitor_event> events;
        detail::lose_unconfirmed(m_published, m_interest, m_follow_ups, m_forget_cb, events, instance);
        commit(std::move(events));
    }

    void evicted(const std::vector<cache_entry> &gone) { m_holds.hold_evicted(gone, m_published, Clock::now()); }

    void release_holds()
    {
        if(auto touched = touch_released(m_holds.take_released(Clock::now())); !touched.empty())
            reconcile(touched);
    }

    void drop_type(const dns_name &type)
    {
        std::vector<monitor_event> events;
        touched_instances kept;
        m_reconfirm.drop_type(type);
        m_follow_ups.drop_type(type);
        for(const auto &instance : m_interest.erase_type(type))
        {
            release(instance, type, kept);
            m_follow_ups.forget(instance);
        }
        for(const auto &instance : m_lookup.instances_under(type))
            release(instance, type, kept);
        for(const auto &instance : m_published.instances_of(type))
        {
            if(m_holds.drop(instance))
                release(instance, type, kept);
            if(m_step.move_to_other_type(instance))
                continue;
            if(auto gone = m_published.erase(instance))
                queue_lost(events, std::move(gone->last_known), loss_reason::unwatched);
        }
        settle(kept, events);
        commit(std::move(events));
    }

    bool references(const mdns_record_variant &record) const { return m_published.references(record); }

    const monitor_lookup<Clock> &lookup() const noexcept { return m_lookup; }

    std::vector<resolved_service> services() const { return m_snapshot.copy(); }

    typename locked_snapshot<resolved_service>::pointer snapshot() const { return m_snapshot.get(); }

private:
    monitor_options &m_opts;
    monitor_interest &m_interest;
    monitor_reconfirm<Clock> &m_reconfirm;
    monitor_follow_ups<Clock> &m_follow_ups;
    const std::shared_ptr<bool> &m_alive;
    refresh_callback m_refresh_cb;
    forget_callback m_forget_cb;
    ptr_refresh_callback m_ptr_refresh_cb;
    forget_callback m_ptr_forget_cb;
    monitor_lookup<Clock> m_lookup;
    monitor_published m_published;
    monitor_instance_view<Clock> m_view;
    monitor_holds<Clock> m_holds;
    locked_snapshot<resolved_service> m_snapshot;
    monitor_instance_step<Clock> m_step;

    void settle(const touched_instances &touched, std::vector<monitor_event> &events)
    {
        auto now = Clock::now();
        host_address_memo memo{touched.hosts()};
        for(const auto &entry : touched.items())
            m_step.reconcile(entry.second, memo, events, now);
    }

    // An instance that another watched type names is reconciled again, which rebuilds its schedules from the cache.
    void release(const dns_name &instance, const dns_name &type, touched_instances &kept)
    {
        m_forget_cb(instance);
        if(auto other = m_lookup.type_of(instance); other && *other != type)
            kept.touch(instance);
    }

    void commit(std::vector<monitor_event> events)
    {
        if(m_published.take_changed())
            m_snapshot.publish(m_published.visible_services());
        fire_events(std::move(events), m_opts, m_alive);
    }
};

}

#endif
