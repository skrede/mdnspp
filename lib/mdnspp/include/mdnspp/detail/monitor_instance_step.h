#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_INSTANCE_STEP_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_INSTANCE_STEP_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/monitor_holds.h"
#include "mdnspp/detail/host_addresses.h"
#include "mdnspp/detail/monitor_events.h"
#include "mdnspp/detail/monitor_lookup.h"
#include "mdnspp/detail/monitor_touched.h"
#include "mdnspp/detail/monitor_interest.h"
#include "mdnspp/detail/monitor_published.h"
#include "mdnspp/detail/monitor_reconfirm.h"
#include "mdnspp/detail/monitor_follow_ups.h"
#include "mdnspp/detail/monitor_transitions.h"
#include "mdnspp/detail/monitor_instance_view.h"

#include "mdnspp/dns_name.h"

#include <vector>
#include <cstdint>
#include <utility>
#include <optional>

namespace mdnspp::detail {

template <typename Clock>
class monitor_instance_step
{
public:
    using refresh_callback = move_only_function<void(const dns_name &, std::optional<uint32_t>)>;
    using forget_callback = move_only_function<void(const dns_name &)>;
    using ptr_refresh_callback = move_only_function<void(const dns_name &, const dns_name &, std::optional<uint32_t>)>;

    monitor_instance_step(monitor_interest &interest, monitor_holds<Clock> &holds, monitor_published &published,
                          const monitor_lookup<Clock> &lookup, monitor_reconfirm<Clock> &reconfirm,
                          monitor_follow_ups<Clock> &follow_ups, const monitor_instance_view<Clock> &view,
                          refresh_callback &refresh_cb, forget_callback &forget_cb,
                          ptr_refresh_callback &ptr_refresh_cb, forget_callback &ptr_forget_cb)
        : m_interest(interest)
        , m_holds(holds)
        , m_published(published)
        , m_lookup(lookup)
        , m_reconfirm(reconfirm)
        , m_follow_ups(follow_ups)
        , m_view(view)
        , m_refresh_cb(refresh_cb)
        , m_forget_cb(forget_cb)
        , m_ptr_refresh_cb(ptr_refresh_cb)
        , m_ptr_forget_cb(ptr_forget_cb)
    {
    }

    void reconcile(const instance_touch &touch, host_address_memo &memo, std::vector<monitor_event> &events,
                   typename Clock::time_point now)
    {
        auto type = gate(touch);
        if(!type)
            return;
        settle(touch, *type, m_view.derive(*type, touch.instance, memo), events, now);
    }

    // An instance is held under one type at a time. When that type no longer names it, another watched type that does
    // takes it over without an event, but only with its SRV cached: a dead host must not stay listed until the PTR of
    // the other type expires.
    bool move_to_other_type(const dns_name &instance)
    {
        const auto *shown = m_published.find(instance);
        auto other = m_lookup.type_of(instance);
        if(!shown || !other || *other == shown->service_type || m_lookup.records(instance, dns_type::srv).empty())
            return false;
        m_published.retype(instance, *other);
        return true;
    }

private:
    monitor_interest &m_interest;
    monitor_holds<Clock> &m_holds;
    monitor_published &m_published;
    const monitor_lookup<Clock> &m_lookup;
    monitor_reconfirm<Clock> &m_reconfirm;
    monitor_follow_ups<Clock> &m_follow_ups;
    const monitor_instance_view<Clock> &m_view;
    refresh_callback &m_refresh_cb;
    forget_callback &m_forget_cb;
    ptr_refresh_callback &m_ptr_refresh_cb;
    forget_callback &m_ptr_forget_cb;

    std::optional<dns_name> gate(const instance_touch &touch)
    {
        if(m_holds.held(touch.instance) && !m_holds.lift(touch, m_lookup))
            return std::nullopt;
        const auto *shown = m_published.find(touch.instance);
        if(shown && !m_view.interest_only(touch.instance) && !m_lookup.names(shown->service_type, touch.instance))
            move_to_other_type(touch.instance);
        auto type = m_view.type_for(touch.instance);
        if(!type)
        {
            m_forget_cb(touch.instance);
            m_ptr_forget_cb(touch.instance);
            m_follow_ups.forget(touch.instance);
        }
        return type;
    }

    void settle(const instance_touch &touch, const dns_name &type, const derived_instance &derived,
                std::vector<monitor_event> &events, typename Clock::time_point now)
    {
        bool was_visible = m_view.visible(touch.instance);
        track_refresh(touch, derived);
        track_ptr_refresh(touch, type, derived);
        // Nobody asks for the PTR of an unwatched type, so its expiry says nothing about the host; the SRV is refreshed
        // and anchors the instance again.
        if(derived.ptr_present)
            m_interest.note_ptr(touch.instance);
        else if(touch.ptr_timed_out_under(type) && !m_lookup.watching(type))
            m_interest.forget_ptr(touch.instance);
        m_reconfirm.after_reconcile(touch, type, derived, was_visible, m_view.interest_only(touch.instance));
        if(!m_view.anchored(touch.instance, derived) && !m_reconfirm.pending(touch.instance))
            lose(touch, events);
        else if(m_published.find(touch.instance))
            update_published(m_published, touch.instance, derived, events);
        else
            publish_if_resolved(m_published, touch.instance, type, derived, events);
        m_follow_ups.after_reconcile(touch.instance, type, touch.origin, derived,
                                     m_view.tracked(touch.instance, derived), m_reconfirm.pending(touch.instance), now);
    }

    void track_refresh(const instance_touch &touch, const derived_instance &derived)
    {
        if(!derived.service || !m_view.anchored(touch.instance, derived))
            m_forget_cb(touch.instance);
        else
            m_refresh_cb(touch.instance, touch.srv_refresh_ttl);
    }

    // A PTR that is gone or withdrawn ends its refresh; an instance that lost only its SRV keeps it.
    void track_ptr_refresh(const instance_touch &touch, const dns_name &type, const derived_instance &derived)
    {
        auto renewed = touch.ptr_ttls.find(type);
        if(!derived.ptr_present || touch.ptr_withdrawn_by(type))
            m_ptr_forget_cb(touch.instance);
        else
            m_ptr_refresh_cb(type, touch.instance,
                             renewed == touch.ptr_ttls.end() ? std::nullopt : std::optional{renewed->second});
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
