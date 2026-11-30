#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_ENGINE_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_ENGINE_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/recv_loop.h"
#include "mdnspp/detail/monitor_querier.h"
#include "mdnspp/detail/monitor_interest.h"
#include "mdnspp/detail/monitor_receiver.h"
#include "mdnspp/detail/monitor_reconfirm.h"
#include "mdnspp/detail/monitor_follow_ups.h"
#include "mdnspp/detail/monitor_reconciler.h"
#include "mdnspp/detail/monitor_cache_hooks.h"
#include "mdnspp/detail/record_cache_access.h"
#include "mdnspp/detail/basic_mdns_peer_base.h"

#include "mdnspp/policy.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/record_cache.h"
#include "mdnspp/cache_options.h"
#include "mdnspp/callback_types.h"
#include "mdnspp/socket_options.h"
#include "mdnspp/monitor_options.h"

#include <span>
#include <string>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <system_error>

namespace mdnspp::detail {

template <policy_like P, typename Clock>
class monitor_engine : protected basic_mdns_peer_base<P>
{
    using base = basic_mdns_peer_base<P>;

protected:
    monitor_engine(typename base::executor_type ex, monitor_options opts, policy_socket_options_t<P> sock_opts,
                   mdns_options mdns_opts, cache_options copts)
        : monitor_engine(checked{}, ex, std::move(opts), std::move(sock_opts), std::move(mdns_opts),
                         std::move(copts), std::error_code{})
    {
    }

    monitor_engine(typename base::executor_type ex, monitor_options opts, policy_socket_options_t<P> sock_opts,
                   mdns_options mdns_opts, cache_options copts, std::error_code &ec)
        : base(ex, std::move(sock_opts), std::move(mdns_opts), ec)
        , m_opts(std::move(opts))
        , m_on_done()
        , m_cache_ec()
        , m_cache(wrap_cache_options(std::move(copts), m_reconciler), m_cache_ec)
        , m_querier(ex, this->m_socket, this->m_multicast_ep, m_cache, m_opts, this->m_mdns_opts, this->m_stopped,
                    this->m_alive, make_sweep_hook(m_reconciler, m_reconfirm, m_follow_ups),
                    make_due_hook(m_follow_ups))
        , m_reconfirm(m_cache, m_opts, this->m_mdns_opts, make_send_hook(m_querier), make_failed_hook(m_reconciler))
        , m_follow_ups(m_cache, m_opts, this->m_mdns_opts, make_send_hook(m_querier), wake_hook(),
                       make_give_up_hook(m_interest, m_follow_ups))
        , m_interest()
        , m_reconciler(m_cache, m_querier.schedule(), m_opts, m_interest, m_reconfirm, m_follow_ups, refresh_hook(),
                       forget_hook())
        , m_receiver(m_cache, m_reconciler)
    {
        install_pinned();
        if(!ec)
            ec = validate();
    }

    // The first-query deadlines are re-seeded before the loop exists; the monitor has no silence
    // semantics and runs until stop().
    void start()
    {
        m_querier.reseed_first_queries();
        this->make_receive_loop(
            infinite_silence_timeout,
            [this](const recv_metadata &meta, std::span<std::byte> data) -> bool
            {
                return m_receiver.handle_packet(meta.sender, data);
            },
            [] {},
            [this](std::error_code ec)
            {
                if(m_opts.on_error)
                    m_opts.on_error(ec, "receive");
            });
        this->m_loop->start();
        m_querier.arm();
    }

    void teardown()
    {
        m_querier.cancel();
        if(this->m_loop)
            this->m_loop->stop();
        if(m_on_done)
        {
            auto cb = std::exchange(m_on_done, {});
            cb(std::error_code{});
        }
    }

    void do_watch(std::string svc_type)
    {
        dns_name type(std::move(svc_type));
        m_querier.watch(type);
        m_reconciler.adopt_type(type);
        if(this->m_loop)
            m_querier.arm();
    }

    void do_query_instance(std::string name)
    {
        dns_name instance(std::move(name));
        m_querier.send_instance_query(instance);
        if(auto type = service_type_of(instance))
            m_reconciler.adopt_instance(instance, *type);
    }

    void do_unwatch(std::string svc_type)
    {
        dns_name type(std::move(svc_type));
        m_reconciler.drop_type(type);
        m_querier.unwatch(type);
    }

    monitor_options m_opts;
    monitor_completion_handler m_on_done;
    std::error_code m_cache_ec;
    record_cache<Clock> m_cache;
    monitor_querier<P, Clock> m_querier;
    monitor_reconfirm<Clock> m_reconfirm;
    monitor_follow_ups<Clock> m_follow_ups;
    monitor_interest m_interest;
    monitor_reconciler<Clock> m_reconciler;
    monitor_receiver<Clock> m_receiver;

private:
    struct checked
    {
    };

    monitor_engine(checked, typename base::executor_type ex, monitor_options opts,
                   policy_socket_options_t<P> sock_opts, mdns_options mdns_opts, cache_options copts,
                   std::error_code ec)
        : monitor_engine(ex, std::move(opts), std::move(sock_opts), std::move(mdns_opts), std::move(copts), ec)
    {
        throw_on_error(ec);
    }

    std::error_code validate() const noexcept
    {
        if(m_cache_ec)
            return m_cache_ec;
        return validate_mdns_options(this->m_mdns_opts);
    }

    void install_pinned()
    {
        record_cache_access<Clock>::set_pinned(
            m_cache, [this](const mdns_record_variant &record) { return m_reconciler.references(record); });
    }

    // A running monitor re-arms so that a long backoff deadline does not sleep past the new fire point.
    typename monitor_reconciler<Clock>::refresh_callback refresh_hook()
    {
        return [this](const dns_name &instance, uint32_t wire_ttl)
        {
            if(m_querier.rebuild_refresh(instance, wire_ttl) && this->m_loop)
                m_querier.arm();
        };
    }

    typename monitor_follow_ups<Clock>::wake_callback wake_hook()
    {
        return [this]
        {
            if(this->m_loop)
                m_querier.arm();
        };
    }

    typename monitor_reconciler<Clock>::forget_callback forget_hook()
    {
        return [this](const dns_name &instance) { m_querier.forget_refresh(instance); };
    }
};

}

#endif
