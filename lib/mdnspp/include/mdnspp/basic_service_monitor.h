#ifndef HPP_GUARD_MDNSPP_BASIC_SERVICE_MONITOR_H
#define HPP_GUARD_MDNSPP_BASIC_SERVICE_MONITOR_H

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/record_cache.h"
#include "mdnspp/cache_options.h"
#include "mdnspp/callback_types.h"
#include "mdnspp/socket_options.h"
#include "mdnspp/monitor_options.h"
#include "mdnspp/resolved_service.h"

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/dns_wire.h"
#include "mdnspp/detail/policy_clock.h"
#include "mdnspp/detail/monitor_requests.h"
#include "mdnspp/detail/monitor_state_access.h"

#include <vector>
#include <cstddef>
#include <utility>
#include <system_error>

namespace mdnspp {

template <policy_like P, typename Clock = detail::policy_clock_t<P>>
class basic_service_monitor : detail::monitor_requests<P, Clock>
{
    using base = detail::monitor_requests<P, Clock>;

public:
    using typename base::executor_type;
    using typename base::socket_type;
    using typename base::timer_type;
    using base::socket;
    using base::cancellation_relay;
    using base::watch;
    using base::unwatch;
    using base::query_service_type;
    using base::query_service_instance;

    basic_service_monitor(const basic_service_monitor &) = delete;
    basic_service_monitor &operator=(const basic_service_monitor &) = delete;
    basic_service_monitor(basic_service_monitor &&) = delete;
    basic_service_monitor &operator=(basic_service_monitor &&) = delete;

    explicit basic_service_monitor(executor_type ex,
                                   monitor_options opts = {},
                                   policy_socket_options_t<P> sock_opts = {},
                                   mdns_options mdns_opts = {},
                                   cache_options copts = {})
        : base(ex, std::move(opts), std::move(sock_opts), std::move(mdns_opts), std::move(copts))
    {
        this->m_relay->attach([this] { stop(); });
    }

    basic_service_monitor(executor_type ex,
                          monitor_options opts,
                          policy_socket_options_t<P> sock_opts,
                          mdns_options mdns_opts,
                          cache_options copts,
                          std::error_code &ec)
        : base(ex, std::move(opts), std::move(sock_opts), std::move(mdns_opts), std::move(copts), ec)
    {
        this->m_relay->attach([this] { stop(); });
    }

    ~basic_service_monitor()
    {
        this->m_relay->detach();
        this->m_alive.reset();
        stop();
        // The posted stop() teardown is dropped by the expired alive guard;
        // complete a still-pending handler instead of silently dropping it.
        if(auto cb = std::exchange(this->m_on_done, {}); cb)
            cb(std::make_error_code(std::errc::operation_canceled));
    }

    void async_start(monitor_completion_handler on_done = {})
    {
        if(auto misuse = this->start_misuse(static_cast<bool>(this->m_loop)))
        {
            if(on_done)
                this->post_guarded([h = std::move(on_done), misuse]() mutable
                {
                    h(misuse);
                });
            return;
        }
        this->m_on_done = std::move(on_done);
        this->start();
    }

    void stop()
    {
        base::stop([this]()
        {
            this->teardown();
        });
    }

    std::vector<resolved_service> services() const
    {
        return this->m_reconciler.services();
    }

    void tick_expired_for_test()
    {
        this->m_cache.erase_expired();
    }

    timer_type &scheduler_timer_for_test() noexcept { return this->m_querier.timer(); }

    std::size_t refresh_schedule_count_for_test() const noexcept
    {
        return this->m_querier.schedule().refresh_count();
    }

    std::size_t cache_reads_for_test() const noexcept { return this->m_reconciler.lookup().reads(); }

    std::size_t follow_up_count_for_test() const noexcept { return this->m_follow_ups.size(); }

    std::size_t follow_up_pending_for_test() const noexcept { return this->m_follow_ups.pending(); }

    std::size_t interest_count_for_test() const noexcept { return this->m_interest.size(); }

    std::size_t reconfirm_count_for_test() const noexcept { return this->m_reconfirm.size(); }

    std::size_t published_count_for_test() const noexcept
    {
        return detail::monitor_state_access<Clock>::published(this->m_reconciler);
    }

    std::size_t hold_count_for_test() const noexcept
    {
        return detail::monitor_state_access<Clock>::holds(this->m_reconciler);
    }

    std::size_t tc_chain_count_for_test() const noexcept { return this->m_querier.chains().size(); }

    void fire_tc_chains_for_test()
    {
        this->m_querier.chains().fire_for_test();
    }
};

}

#endif
