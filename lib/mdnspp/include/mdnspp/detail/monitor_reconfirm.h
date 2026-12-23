#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECONFIRM_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECONFIRM_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/dns_query_multi.h"
#include "mdnspp/detail/follow_up_needs.h"
#include "mdnspp/detail/monitor_queries.h"
#include "mdnspp/detail/monitor_touched.h"
#include "mdnspp/detail/monitor_schedule.h"
#include "mdnspp/detail/monitor_ptr_refresh.h"
#include "mdnspp/detail/record_cache_access.h"
#include "mdnspp/detail/monitor_reconfirm_table.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/record_cache.h"
#include "mdnspp/monitor_options.h"

#include <memory>
#include <vector>
#include <cstddef>
#include <utility>
#include <variant>

namespace mdnspp::detail {

template <typename Clock>
class monitor_reconfirm
{
    using time_point = typename Clock::time_point;

public:
    using send_callback = move_only_function<void(std::vector<std::vector<std::byte>>)>;
    using failed_callback = move_only_function<void(const dns_name &)>;

    monitor_reconfirm(record_cache<Clock> &cache, monitor_ptr_refresh<Clock> &ptr_floor, const monitor_options &opts,
                      const mdns_options &mdns_opts, send_callback send_cb, failed_callback failed_cb)
        : m_cache(cache)
        , m_opts(opts)
        , m_mdns_opts(mdns_opts)
        , m_ptr_floor(ptr_floor)
        , m_send_cb(std::move(send_cb))
        , m_failed_cb(std::move(failed_cb))
        , m_table()
    {
    }

    void after_reconcile(const instance_touch &touch, const dns_name &type, const derived_instance &derived,
                         bool was_visible, bool interest_only)
    {
        if(starts(touch, derived, was_visible))
            m_table.start(touch.instance, type, dns_type::ptr, Clock::now());
        else if(starts_srv(touch, derived, was_visible, interest_only))
            m_table.start(touch.instance, type, dns_type::srv, Clock::now());
        else if(settled(touch, derived, interest_only))
            m_table.cancel(touch.instance);
    }

    bool pending(const dns_name &instance) const { return m_table.pending(instance); }

    std::size_t size() const noexcept { return m_table.size(); }

    void drop_type(const dns_name &type) { m_table.cancel_type(type); }

    // A failure removes cached records, which reaches user callbacks that may destroy the monitor.
    void on_sweep(const std::weak_ptr<bool> &alive)
    {
        auto now = Clock::now();
        auto ready = [this, now](const question_key &question)
        { return question.type != dns_type::ptr || m_ptr_floor.floor_of(question.name) <= now; };
        for(const auto &question : m_table.take_due_queries(now, ready))
        {
            send_query(question, now);
            if(alive.expired())
                return;
        }
        for(const auto &failure : m_table.take_failed(now))
            if(!alive.expired())
                resolve_failure(failure, alive);
    }

private:
    record_cache<Clock> &m_cache;
    const monitor_options &m_opts;
    const mdns_options &m_mdns_opts;
    monitor_ptr_refresh<Clock> &m_ptr_floor;
    send_callback m_send_cb;
    failed_callback m_failed_cb;
    monitor_reconfirm_table<Clock> m_table;

    bool starts(const instance_touch &touch, const derived_instance &derived, bool was_visible) const
    {
        return was_visible && touch.srv_expired && !touch.srv_goodbye && derived.ptr_present && !derived.service
            && monitor_schedule<Clock>::refreshes(m_opts.mode);
    }

    bool settled(const instance_touch &touch, const derived_instance &derived, bool interest_only) const
    {
        if(interest_only)
            return derived.service.has_value();
        return touch.ptr_answered || derived.service || !derived.ptr_present;
    }

    bool starts_srv(const instance_touch &touch, const derived_instance &derived, bool was_visible,
                    bool interest_only) const
    {
        return interest_only && was_visible && touch.srv_expired && !touch.srv_goodbye && !derived.service
            && monitor_schedule<Clock>::refreshes(m_opts.mode);
    }

    std::vector<std::vector<std::byte>> build_query(const question_key &question) const
    {
        if(question.type == dns_type::ptr)
            return build_ptr_query(question.name, m_cache.find(question.name, dns_type::ptr), m_mdns_opts,
                                   m_table.disputed(question.name));
        const std::vector<query_question> questions{{question.name, question.type, {}}};
        return build_multi_query(questions, m_mdns_opts.max_query_payload);
    }

    void send_query(const question_key &question, time_point now)
    {
        auto packets = build_query(question);
        if(packets.empty())
            return;
        if(question.type == dns_type::ptr)
            m_ptr_floor.note_query(question.name, now);
        m_send_cb(std::move(packets));
    }

    // The cache is read again because the record may have come back while the reconfirm ran.
    void resolve_failure(const reconfirm_failure &failure, const std::weak_ptr<bool> &alive)
    {
        if(!record_cache_access<Clock>::lookup(m_cache, failure.instance, dns_type::srv).empty())
            return;
        if(failure.kind == dns_type::srv)
            m_failed_cb(failure.instance);
        else
            flush_unanswered(failure.instance, failure.type, alive);
    }

    void flush_unanswered(const dns_name &instance, const dns_name &type, const std::weak_ptr<bool> &alive)
    {
        for(const auto &cached : record_cache_access<Clock>::lookup(m_cache, type, dns_type::ptr))
        {
            const auto *ptr = std::get_if<record_ptr>(&cached.entry.record);
            if(ptr && ptr->ptr_name == instance)
                record_cache_access<Clock>::remove(m_cache, cached.entry.record);
            if(alive.expired())
                return;
        }
    }
};

}

#endif
