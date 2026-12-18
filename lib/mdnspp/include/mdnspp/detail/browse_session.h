#ifndef HPP_GUARD_MDNSPP_DETAIL_BROWSE_SESSION_H
#define HPP_GUARD_MDNSPP_DETAIL_BROWSE_SESSION_H

#include "mdnspp/detail/browse_index.h"
#include "mdnspp/detail/browse_scope.h"
#include "mdnspp/detail/policy_clock.h"
#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/query_backoff.h"
#include "mdnspp/detail/browse_pending.h"
#include "mdnspp/detail/dns_query_multi.h"
#include "mdnspp/detail/follow_up_needs.h"
#include "mdnspp/detail/follow_up_table.h"

#include "mdnspp/policy.h"
#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/callback_types.h"
#include "mdnspp/resolved_service.h"

#include <set>
#include <span>
#include <atomic>
#include <chrono>
#include <memory>
#include <random>
#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <algorithm>
#include <system_error>

namespace mdnspp::detail {

template <policy_like P>
class browse_session
{
    using clock_type = policy_clock_t<P>;
    using time_point = typename clock_type::time_point;

public:
    using executor_type = typename P::executor_type;
    using socket_type = typename P::socket_type;
    using timer_type = typename P::timer_type;

    browse_session(executor_type ex, socket_type &socket, const endpoint &destination, const mdns_options &opts,
                   const std::atomic<bool> &stopped, const std::shared_ptr<bool> &alive, error_handler &on_error)
        : m_rng(std::random_device{}())
        , m_timer(ex)
        , m_socket(socket)
        , m_opts(opts)
        , m_destination(destination)
        , m_stopped(stopped)
        , m_alive(alive)
        , m_error_cb(on_error)
        , m_type()
        , m_index()
        , m_table()
        , m_pending()
        , m_replanned(0)
    {
    }

    timer_type &timer() noexcept { return m_timer; }

    const question_counts &pending() const noexcept { return m_pending.counts(); }

    std::size_t reads() const noexcept { return m_index.lookup().reads() + m_replanned; }

    void start(const dns_name &type)
    {
        m_type = type;
        m_index.reset(type);
        m_table = follow_up_table<clock_type>();
        m_pending.clear();
        m_replanned = 0;
    }

    void cancel() { m_timer.cancel(); }

    std::vector<resolved_service> services() const { return browse_results(m_index.lookup(), m_type); }

    std::vector<mdns_record_variant> admit(std::vector<mdns_record_variant> batch, const std::string &origin)
    {
        std::set<dns_name> touched;
        auto admitted = m_index.admit(std::move(batch), origin, m_pending.counts(), touched);
        if(admitted.empty())
            return admitted;
        auto first_due = clock_type::now() + initial_query_delay(m_rng, m_opts);
        for(const auto &instance : touched)
            plan_instance(instance, origin, first_due);
        arm();
        return admitted;
    }

private:
    std::mt19937 m_rng;
    timer_type m_timer;
    socket_type &m_socket;
    const mdns_options &m_opts;
    const endpoint &m_destination;
    const std::atomic<bool> &m_stopped;
    const std::shared_ptr<bool> &m_alive;
    error_handler &m_error_cb;
    dns_name m_type;
    browse_index m_index;
    follow_up_table<clock_type> m_table;
    pending_questions m_pending;
    std::size_t m_replanned;

    static std::vector<question_key> needs_of(const dns_name &instance, const span_lookup &lookup)
    {
        auto find = [&lookup](const dns_name &name, dns_type type) { return lookup.find(name, type); };
        return follow_up_needs(instance, resolve_instance(instance, find));
    }

    void plan_instance(const dns_name &instance, const std::string &origin, time_point first_due)
    {
        if(!m_index.in_scope(instance))
        {
            m_pending.release(instance);
            m_table.forget(instance);
            return;
        }
        auto needs = needs_of(instance, m_index.lookup());
        ++m_replanned;
        m_table.plan(instance, m_type, origin, needs, first_due);
        m_pending.hold(instance, std::move(needs));
    }

    void arm()
    {
        auto next = m_table.next_due();
        if(!next || m_stopped.load(std::memory_order_acquire))
        {
            m_timer.cancel();
            return;
        }
        auto wait = std::chrono::ceil<std::chrono::milliseconds>(*next - clock_type::now());
        m_timer.expires_after((std::max)(wait, std::chrono::milliseconds{0}));
        m_timer.async_wait([this, guard = std::weak_ptr<bool>(m_alive)](std::error_code ec)
        {
            if(ec || !guard.lock() || m_stopped.load(std::memory_order_acquire))
                return;
            send_due();
        });
    }

    void send_due()
    {
        auto now = clock_type::now();
        auto due = m_table.take_due(now, now + initial_query_delay(m_rng, m_opts), [this](const question_key &key) {
            return m_index.lookup().has(key.name, key.type);
        });
        std::vector<query_question> questions;
        for(const auto &key : due.questions)
            questions.push_back({key.name, key.type, {}});
        const std::weak_ptr<bool> alive(m_alive);
        for(const auto &packet : build_multi_query(questions, m_opts.max_query_payload))
        {
            send(packet);
            if(alive.expired() || m_stopped.load(std::memory_order_acquire))
                return;
        }
        arm();
    }

    void send(const std::vector<std::byte> &packet)
    {
        std::error_code ec;
        m_socket.send(m_destination, std::span<const std::byte>(packet), ec);
        if(ec && m_error_cb)
            m_error_cb(ec, "follow-up send");
    }
};

}

#endif
