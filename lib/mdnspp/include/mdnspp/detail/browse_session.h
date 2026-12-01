#ifndef HPP_GUARD_MDNSPP_DETAIL_BROWSE_SESSION_H
#define HPP_GUARD_MDNSPP_DETAIL_BROWSE_SESSION_H

#include "mdnspp/detail/span_lookup.h"
#include "mdnspp/detail/browse_scope.h"
#include "mdnspp/detail/policy_clock.h"
#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/query_backoff.h"
#include "mdnspp/detail/dns_query_multi.h"
#include "mdnspp/detail/follow_up_needs.h"
#include "mdnspp/detail/follow_up_table.h"

#include "mdnspp/policy.h"
#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/callback_types.h"

#include <set>
#include <span>
#include <atomic>
#include <chrono>
#include <memory>
#include <random>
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
        , m_on_error(on_error)
        , m_type()
        , m_table()
        , m_needs()
        , m_planned()
        , m_reads(0)
    {
    }

    timer_type &timer() noexcept { return m_timer; }

    const std::vector<question_key> &pending() const noexcept { return m_needs; }

    std::size_t reads() const noexcept { return m_reads; }

    void start(const dns_name &type) { m_type = type; }

    void cancel() { m_timer.cancel(); }

    void replan(std::span<const mdns_record_variant> collected)
    {
        span_lookup lookup{collected};
        auto first_due = clock_type::now() + initial_query_delay(m_rng, m_opts);
        std::set<dns_name> scoped;
        m_needs.clear();
        for(const auto &instance : scoped_instances(lookup, m_type))
        {
            auto needs = needs_of(instance, lookup);
            ++m_reads;
            m_needs.insert(m_needs.end(), needs.begin(), needs.end());
            m_table.plan(instance, m_type, needs, first_due);
            scoped.insert(instance);
        }
        m_reads += lookup.reads();
        forget_vanished(scoped);
        arm();
    }

private:
    std::mt19937 m_rng;
    timer_type m_timer;
    socket_type &m_socket;
    const mdns_options &m_opts;
    const endpoint &m_destination;
    const std::atomic<bool> &m_stopped;
    const std::shared_ptr<bool> &m_alive;
    error_handler &m_on_error;
    dns_name m_type;
    follow_up_table<clock_type> m_table;
    std::vector<question_key> m_needs;
    std::set<dns_name> m_planned;
    std::size_t m_reads;

    static std::vector<question_key> needs_of(const dns_name &instance, const span_lookup &lookup)
    {
        auto find = [&lookup](const dns_name &name, dns_type type) { return lookup.find(name, type); };
        return follow_up_needs(instance, resolve_instance(instance, find));
    }

    void forget_vanished(std::set<dns_name> scoped)
    {
        for(const auto &instance : m_planned)
        {
            if(!scoped.contains(instance))
                m_table.forget(instance);
        }
        m_planned = std::move(scoped);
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
        m_timer.expires_after(std::max(wait, std::chrono::milliseconds{0}));
        m_timer.async_wait([this, guard = std::weak_ptr<bool>(m_alive)](std::error_code ec)
        {
            if(ec || !guard.lock() || m_stopped.load(std::memory_order_acquire))
                return;
            send_due();
        });
    }

    // replan keeps the table equal to what the collected records still lack, so no key in it is ever satisfied.
    void send_due()
    {
        auto due = m_table.take_due(clock_type::now(), [](const question_key &) { return false; });
        std::vector<query_question> questions;
        for(const auto &key : due)
            questions.push_back({key.name, key.type, {}});
        for(const auto &packet : build_multi_query(questions, m_opts.max_query_payload))
            send(packet);
        arm();
    }

    void send(const std::vector<std::byte> &packet)
    {
        std::error_code ec;
        m_socket.send(m_destination, std::span<const std::byte>(packet), ec);
        if(ec && m_on_error)
            m_on_error(ec, "follow-up send");
    }
};

}

#endif
