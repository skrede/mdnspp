#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECONCILER_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECONCILER_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/monitor_holds.h"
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
#include "mdnspp/detail/monitor_transitions.h"
#include "mdnspp/detail/monitor_instance_view.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/record_cache.h"
#include "mdnspp/monitor_options.h"
#include "mdnspp/resolved_service.h"

#include <vector>
#include <cstdint>
#include <utility>

namespace mdnspp::detail {

template <typename Clock>
class monitor_reconciler
{
    template <typename> friend struct monitor_state_access;

public:
    using refresh_callback = move_only_function<void(const dns_name &, uint32_t)>;
    using forget_callback = move_only_function<void(const dns_name &)>;

    monitor_reconciler(const record_cache<Clock> &cache, const monitor_schedule<Clock> &schedule,
                       monitor_options &opts, monitor_interest &interest, monitor_reconfirm<Clock> &reconfirm,
                       monitor_follow_ups<Clock> &follow_ups, refresh_callback refresh_cb, forget_callback forget_cb)
        : m_opts(opts)
        , m_interest(interest)
        , m_reconfirm(reconfirm)
        , m_follow_ups(follow_ups)
        , m_refresh_cb(std::move(refresh_cb))
        , m_forget_cb(std::move(forget_cb))
        , m_lookup(cache, schedule, interest)
        , m_published()
        , m_view(m_lookup, m_published, interest)
        , m_holds()
        , m_snapshot()
    {
    }

    void reconcile(const touched_instances &touched)
    {
        std::vector<monitor_event> events;
        auto now = Clock::now();
        for(const auto &entry : touched.items())
            reconcile_instance(entry.second, events, now);
        commit(std::move(events));
    }

    void expire(const std::vector<cache_entry> &expired)
    {
        reconcile(touch_expired_all(expired, m_lookup.target_index()));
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
        m_reconfirm.drop_type(type);
        m_follow_ups.drop_type(type);
        m_interest.erase_type(type);
        for(const auto &instance : m_lookup.instances_under(type))
            m_forget_cb(instance);
        for(const auto &instance : m_published.instances_of(type))
        {
            if(m_holds.drop(instance))
                m_forget_cb(instance);
            if(auto gone = m_published.erase(instance))
                queue_lost(events, std::move(gone->last_known), loss_reason::unwatched);
        }
        commit(std::move(events));
    }

    bool references(const mdns_record_variant &record) const { return m_published.references(record); }

    const monitor_lookup<Clock> &lookup() const noexcept { return m_lookup; }

    std::vector<resolved_service> services() const { return m_snapshot.copy(); }

private:
    monitor_options &m_opts;
    monitor_interest &m_interest;
    monitor_reconfirm<Clock> &m_reconfirm;
    monitor_follow_ups<Clock> &m_follow_ups;
    refresh_callback m_refresh_cb;
    forget_callback m_forget_cb;
    monitor_lookup<Clock> m_lookup;
    monitor_published m_published;
    monitor_instance_view<Clock> m_view;
    monitor_holds<Clock> m_holds;
    locked_snapshot<resolved_service> m_snapshot;

    void commit(std::vector<monitor_event> events)
    {
        m_snapshot.publish(m_published.visible_services());
        fire_events(std::move(events), m_opts);
    }

    void reconcile_instance(const instance_touch &touch, std::vector<monitor_event> &events,
                            typename Clock::time_point now)
    {
        if(m_holds.held(touch.instance) && !m_holds.lift(touch, m_lookup))
            return;
        auto type = m_view.type_for(touch.instance);
        if(!type)
        {
            m_forget_cb(touch.instance);
            m_follow_ups.forget(touch.instance);
            return;
        }
        auto derived = m_view.derive(*type, touch.instance);
        bool was_visible = m_view.visible(touch.instance);
        track_refresh(touch, derived);
        if(derived.ptr_present)
            m_interest.note_ptr(touch.instance);
        m_reconfirm.after_reconcile(touch, *type, derived, was_visible, m_view.interest_only(touch.instance));
        if(!m_view.anchored(touch.instance, derived) && !m_reconfirm.pending(touch.instance))
            lose(touch, events);
        else if(m_published.find(touch.instance))
            update_published(m_published, touch.instance, derived, events);
        else
            publish_if_resolved(m_published, touch.instance, *type, derived, events);
        m_follow_ups.after_reconcile(touch.instance, *type, derived, m_view.tracked(touch.instance, derived),
                                     m_reconfirm.pending(touch.instance), now);
    }

    void track_refresh(const instance_touch &touch, const derived_instance &derived)
    {
        if(!derived.ptr_present || !derived.service)
            m_forget_cb(touch.instance);
        else if(touch.srv_refresh_ttl)
            m_refresh_cb(touch.instance, *touch.srv_refresh_ttl);
    }

    void lose(const instance_touch &touch, std::vector<monitor_event> &events)
    {
        auto gone = m_published.erase(touch.instance);
        if(!gone)
            return;
        queue_lost(events, std::move(gone->last_known), m_view.loss_of(touch));
        m_interest.erase(touch.instance);
    }
};

}

#endif
