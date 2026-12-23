#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_QUERIER_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_QUERIER_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/query_backoff.h"
#include "mdnspp/detail/monitor_queries.h"
#include "mdnspp/detail/monitor_adoption.h"
#include "mdnspp/detail/monitor_schedule.h"
#include "mdnspp/detail/monitor_tc_chains.h"

#include "mdnspp/policy.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/record_cache.h"
#include "mdnspp/monitor_options.h"

#include <span>
#include <atomic>
#include <chrono>
#include <memory>
#include <random>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <system_error>

namespace mdnspp::detail {

template <policy_like P, typename Clock>
class monitor_querier
{
public:
    using executor_type = typename P::executor_type;
    using socket_type = typename P::socket_type;
    using timer_type = typename P::timer_type;
    using time_point = typename Clock::time_point;
    using due_callback = move_only_function<std::optional<time_point>()>;

    monitor_querier(executor_type ex, socket_type &socket, const endpoint &destination, record_cache<Clock> &cache,
                    monitor_options &opts, const mdns_options &mdns_opts, const std::atomic<bool> &stopped,
                    const std::shared_ptr<bool> &alive, move_only_function<void()> sweep_cb, due_callback due_cb)
        : m_rng(std::random_device{}())
        , m_timer(ex)
        , m_socket(socket)
        , m_opts(opts)
        , m_cache(cache)
        , m_destination(destination)
        , m_chains(ex, stopped, alive, mdns_opts, [this](const std::vector<std::byte> &packet) { send(packet, "query send"); })
        , m_mdns_opts(mdns_opts)
        , m_schedule()
        , m_stopped(stopped)
        , m_alive(alive)
        , m_sweep_cb(std::move(sweep_cb))
        , m_due_cb(std::move(due_cb))
    {
    }

    timer_type &timer() noexcept { return m_timer; }
    const monitor_schedule<Clock> &schedule() const noexcept { return m_schedule; }
    monitor_ptr_refresh<Clock> &ptr_floor() noexcept { return m_schedule.ptr_refresh(); }
    monitor_tc_chains<P> &chains() noexcept { return m_chains; }
    const monitor_tc_chains<P> &chains() const noexcept { return m_chains; }

    void watch(const dns_name &type)
    {
        if(m_schedule.add_watch(type, [this] { return initial_query_delay(m_rng, m_mdns_opts); }) && refreshing())
            adopt_cached(m_schedule, type, m_cache, m_mdns_opts, m_rng);
    }

    void unwatch(const dns_name &type) { m_schedule.remove_watch(type); }

    void reseed_first_queries()
    {
        m_schedule.reseed_first_queries([this] { return initial_query_delay(m_rng, m_mdns_opts); });
    }

    bool rebuild_refresh(const dns_name &instance, std::optional<uint32_t> wire_ttl)
    {
        return refreshing() && refresh_srv(m_schedule, instance, wire_ttl, m_cache, m_mdns_opts, m_rng);
    }

    void forget_refresh(const dns_name &instance) { m_schedule.srv_refresh().drop(instance); }

    bool rebuild_ptr_refresh(const dns_name &type, const dns_name &instance, std::optional<uint32_t> wire_ttl)
    {
        return refreshing() && refresh_ptr(m_schedule, type, instance, wire_ttl, m_cache, m_mdns_opts, m_rng);
    }

    void forget_ptr_refresh(const dns_name &instance) { m_schedule.ptr_refresh().drop(instance); }

    void arm()
    {
        auto now = Clock::now();
        auto wakeup = m_schedule.next_wakeup(m_opts.mode);
        if(auto due = m_due_cb(); due && *due < wakeup)
            wakeup = *due;
        auto delay = std::chrono::ceil<std::chrono::milliseconds>(wakeup - now);

        m_timer.expires_after((std::max)(delay, std::chrono::milliseconds{0}));
        auto guard = std::weak_ptr<bool>(m_alive);
        m_timer.async_wait([this, guard](std::error_code ec)
        {
            if(ec || !guard.lock())
                return;
            on_tick();
        });
    }

    void cancel()
    {
        m_timer.cancel();
        m_chains.cancel();
    }

    // The send results are false when a failed send's on_error destroyed the monitor.
    bool send_ptr_query(std::string_view svc_type, const std::vector<dns_name> &refreshed = {})
    {
        auto packets = ptr_query_packets(m_cache, svc_type, refreshed, m_mdns_opts);
        return packets.empty() || m_chains.send(std::move(packets));
    }

    bool send_instance_query(const dns_name &instance)
    {
        auto packets = instance_query_packets(m_cache, instance, m_mdns_opts);
        return packets.empty() || m_chains.send(std::move(packets));
    }

private:
    std::mt19937 m_rng;
    timer_type m_timer;
    socket_type &m_socket;
    monitor_options &m_opts;
    record_cache<Clock> &m_cache;
    const endpoint &m_destination;
    monitor_tc_chains<P> m_chains;
    const mdns_options &m_mdns_opts;
    monitor_schedule<Clock> m_schedule;
    const std::atomic<bool> &m_stopped;
    const std::shared_ptr<bool> &m_alive;
    move_only_function<void()> m_sweep_cb;
    due_callback m_due_cb;

    bool refreshing() const { return m_schedule.refreshes(m_opts.mode) && !m_mdns_opts.ttl_refresh_thresholds.empty(); }

    // Expired records are swept on every tick, in every mode.
    void on_tick()
    {
        if(m_stopped.load(std::memory_order_acquire))
            return;
        const std::weak_ptr<bool> guard = m_alive;
        m_schedule.note_sweep(Clock::now());
        m_cache.erase_expired();
        if(guard.expired())
            return;
        m_sweep_cb();
        if(guard.expired())
            return;
        if(send_due_queries(Clock::now()))
            arm();
    }

    bool send_due_queries(time_point now)
    {
        for(const auto &type : m_schedule.take_due_watches(m_opts.mode, now, m_mdns_opts))
        {
            if(!send_ptr_query(type))
                return false;
        }
        for(const auto &due : m_schedule.take_due_ptr_refreshes(m_opts.mode, now))
        {
            if(!send_ptr_query(due.type.str(), due.instances))
                return false;
        }
        for(const auto &instance : m_schedule.take_due_refreshes(m_opts.mode, now))
        {
            if(!send_instance_query(instance))
                return false;
        }
        return true;
    }

    void send(const std::vector<std::byte> &packet, std::string_view context)
    {
        std::error_code ec;
        m_socket.send(m_destination, std::span<const std::byte>(packet), ec);
        if(ec && m_opts.on_error)
            m_opts.on_error(ec, context);
    }
};

}

#endif
