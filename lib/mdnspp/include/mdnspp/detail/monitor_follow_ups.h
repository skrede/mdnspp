#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_FOLLOW_UPS_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_FOLLOW_UPS_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/query_backoff.h"
#include "mdnspp/detail/dns_query_multi.h"
#include "mdnspp/detail/follow_up_needs.h"
#include "mdnspp/detail/follow_up_table.h"
#include "mdnspp/detail/monitor_queries.h"
#include "mdnspp/detail/monitor_schedule.h"
#include "mdnspp/detail/record_cache_access.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/record_cache.h"
#include "mdnspp/monitor_options.h"

#include <memory>
#include <random>
#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <optional>

namespace mdnspp::detail {

template <typename Clock>
class monitor_follow_ups
{
    struct batch
    {
        typename Clock::time_point at;
        typename Clock::time_point due;
    };

public:
    using time_point = typename Clock::time_point;
    using send_callback = move_only_function<void(std::vector<std::vector<std::byte>>)>;
    using wake_callback = move_only_function<void()>;
    using give_up_callback = move_only_function<void(const dns_name &)>;

    monitor_follow_ups(record_cache<Clock> &cache, const monitor_options &opts, const mdns_options &mdns_opts,
                       const std::shared_ptr<bool> &alive, send_callback send_cb, wake_callback wake_cb,
                       give_up_callback give_up_cb)
        : m_rng(std::random_device{}())
        , m_cache(cache)
        , m_opts(opts)
        , m_mdns_opts(mdns_opts)
        , m_alive(alive)
        , m_send_cb(std::move(send_cb))
        , m_wake_cb(std::move(wake_cb))
        , m_give_up_cb(std::move(give_up_cb))
        , m_table()
        , m_batch()
    {
    }

    void after_reconcile(const dns_name &instance, const dns_name &type, const std::string &origin,
                         const derived_instance &derived, bool tracked, bool srv_reconfirming, time_point now)
    {
        if(!monitor_schedule<Clock>::refreshes(m_opts.mode))
            return;
        auto needs = tracked ? follow_up_needs(instance, derived) : std::vector<question_key>{};
        if(srv_reconfirming)
            std::erase(needs, question_key{instance, dns_type::srv});
        if(needs.empty())
            forget(instance);
        else
            wake_if_earlier([&] { m_table.plan(instance, type, origin, needs, first_due(now)); });
    }

    void on_sweep()
    {
        auto find = [this](const dns_name &name, dns_type type) {
            return record_cache_access<Clock>::lookup(m_cache, name, type);
        };
        auto now = Clock::now();
        auto due = m_table.take_due(now, first_due(now), [&](const question_key &question) {
            return !find(question.name, question.type).empty();
        });
        std::vector<query_question> questions;
        for(const auto &question : due.questions)
            add_question(questions, question.name, question.type, find, m_mdns_opts.ka_suppression_fraction);
        auto packets = build_multi_query(questions, m_mdns_opts.max_query_payload);
        const std::weak_ptr<bool> guard = m_alive;
        if(!packets.empty())
            m_send_cb(std::move(packets));
        if(guard.expired())
            return;
        for(const auto &instance : due.given_up)
        {
            if(find(instance, dns_type::srv).empty())
                m_give_up_cb(instance);
        }
    }

    void forget(const dns_name &instance) { wake_if_earlier([&] { m_table.forget(instance); }); }

    void drop_type(const dns_name &type) { wake_if_earlier([&] { m_table.forget_type(type); }); }

    std::optional<time_point> next_due() const { return m_table.next_due(); }

    std::size_t size() const noexcept { return m_table.size(); }

    std::size_t pending() const noexcept { return m_table.pending(); }

private:
    std::mt19937 m_rng;
    record_cache<Clock> &m_cache;
    const monitor_options &m_opts;
    const mdns_options &m_mdns_opts;
    const std::shared_ptr<bool> &m_alive;
    send_callback m_send_cb;
    wake_callback m_wake_cb;
    give_up_callback m_give_up_cb;
    follow_up_table<Clock> m_table;
    std::optional<batch> m_batch;

    template <typename Change>
    void wake_if_earlier(Change &&change)
    {
        auto before = m_table.next_due();
        change();
        if(auto after = m_table.next_due(); after && (!before || *after < *before))
            m_wake_cb();
    }

    // RFC 6762 section 5.2: "a Multicast DNS querier SHOULD also delay the first query of the series by a randomly
    // chosen amount in the range 20-120 ms". Every key one reconcile batch creates shares the draw.
    time_point first_due(time_point now)
    {
        if(!m_batch || m_batch->at != now)
            m_batch = batch{now, now + initial_query_delay(m_rng, m_mdns_opts)};
        return m_batch->due;
    }
};

}

#endif
