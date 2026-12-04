#ifndef HPP_GUARD_MDNSPP_DETAIL_DISCOVERY_ENGINE_H
#define HPP_GUARD_MDNSPP_DETAIL_DISCOVERY_ENGINE_H

#include "mdnspp/detail/recv_loop.h"
#include "mdnspp/detail/browse_session.h"
#include "mdnspp/detail/query_deadline.h"
#include "mdnspp/detail/name_validation.h"
#include "mdnspp/detail/discovery_packets.h"
#include "mdnspp/detail/discovery_operation.h"
#include "mdnspp/detail/basic_mdns_peer_base.h"
#include "mdnspp/detail/discovery_query_sender.h"

#include "mdnspp/policy.h"
#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/query_options.h"
#include "mdnspp/callback_types.h"
#include "mdnspp/socket_options.h"

#include <span>
#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <string_view>
#include <system_error>

namespace mdnspp::detail {

template <policy_like P>
class discovery_engine : protected basic_mdns_peer_base<P>
{
    using base = basic_mdns_peer_base<P>;

protected:
    discovery_engine(typename base::executor_type ex, query_options opts, policy_socket_options_t<P> sock_opts,
                     mdns_options mdns_opts)
        : base(ex, std::move(sock_opts), std::move(mdns_opts))
        , m_silence_timeout(opts.silence_timeout)
        , m_max_duration(opts.max_duration)
        , m_sender(ex, this->m_socket, this->multicast_endpoint(), this->m_mdns_opts, this->m_stopped,
                   this->m_alive, this->qu_history(), m_on_error)
        , m_browse(ex, this->m_socket, this->multicast_endpoint(), this->m_mdns_opts, this->m_stopped,
                   this->m_alive, m_on_error)
        , m_deadline(ex, this->m_stopped, this->m_alive)
        , m_on_error(std::move(opts.on_error))
        , m_on_record(std::move(opts.on_record))
    {
        throw_on_error(validate());
    }

    discovery_engine(typename base::executor_type ex, query_options opts, policy_socket_options_t<P> sock_opts,
                     mdns_options mdns_opts, std::error_code &ec)
        : base(ex, std::move(sock_opts), std::move(mdns_opts), ec)
        , m_silence_timeout(opts.silence_timeout)
        , m_max_duration(opts.max_duration)
        , m_sender(ex, this->m_socket, this->multicast_endpoint(), this->m_mdns_opts, this->m_stopped,
                   this->m_alive, this->qu_history(), m_on_error)
        , m_browse(ex, this->m_socket, this->multicast_endpoint(), this->m_mdns_opts, this->m_stopped,
                   this->m_alive, m_on_error)
        , m_deadline(ex, this->m_stopped, this->m_alive)
        , m_on_error(std::move(opts.on_error))
        , m_on_record(std::move(opts.on_record))
    {
        if(!ec)
            ec = validate();
    }

    std::error_code query_misuse(std::string_view service_type) const
    {
        auto misuse = this->start_misuse(m_operation.active());
        if(!misuse)
            misuse = validate_dns_name(service_type, 1);
        return misuse;
    }

    template <typename Result, typename Handler>
    bool reject(std::error_code misuse, Handler &on_done)
    {
        if(!misuse)
            return false;
        if(on_done)
            this->post_guarded([h = std::move(on_done), misuse]() mutable
            {
                h(misuse, std::vector<Result>{});
            });
        return true;
    }

    void do_query(std::string svc_type, response_mode mode)
    {
        send_ptr_query(std::move(svc_type), mode);
        start_receiving([this](const recv_metadata &meta, std::span<std::byte> data) -> bool
        {
            return collect_discovered(meta.sender, data, m_service_type, m_on_record, m_operation.results(),
                                      m_operation.quota(), this->m_alive);
        });
    }

    void do_browse(std::string svc_type, response_mode mode)
    {
        send_ptr_query(std::move(svc_type), mode);
        m_browse.start(m_service_type);
        start_receiving([this](const recv_metadata &meta, std::span<std::byte> data) -> bool
        {
            return on_browse_packet(meta.sender, data);
        });
    }

    void do_enumerate(response_mode mode)
    {
        m_operation.types().clear();
        m_sender.send_enumeration(mode);
        start_receiving([this](const recv_metadata &meta, std::span<std::byte> data) -> bool
        {
            return collect_enumerated(meta.sender, data, m_operation.types());
        });
    }

    void complete_pending(std::error_code ec)
    {
        m_operation.complete_pending(ec, [this]() { return m_browse.services(); });
    }

    std::chrono::milliseconds m_silence_timeout;
    std::chrono::milliseconds m_max_duration;
    discovery_query_sender<P> m_sender;
    browse_session<P> m_browse;
    query_deadline<P> m_deadline;
    dns_name m_service_type;
    error_handler m_on_error;
    record_callback m_on_record;
    discovery_operation m_operation;

private:
    std::error_code validate() const noexcept
    {
        const std::error_code ec = validate_query_durations(m_silence_timeout, m_max_duration);
        return ec ? ec : validate_mdns_options(this->m_mdns_opts);
    }

    void start_receiving(typename recv_loop<P>::packet_handler on_packet)
    {
        this->make_receive_loop(
            m_silence_timeout,
            std::move(on_packet),
            [this]() { complete_operation(); },
            [this](std::error_code ec)
            {
                if(m_on_error)
                    m_on_error(ec, "receive");
            });
        this->m_loop->start();
        m_deadline.start(m_max_duration, [this]() { complete_operation(); });
    }

    void complete_operation()
    {
        this->m_loop->stop();
        m_sender.timer().cancel();
        m_browse.cancel();
        m_deadline.cancel();
        m_operation.complete_naturally([this]() { return m_browse.services(); });
    }

    void send_ptr_query(std::string svc_type, response_mode mode)
    {
        m_operation.reset_collected();
        m_service_type = dns_name(std::move(svc_type));
        m_sender.send_ptr(m_service_type, std::span<const mdns_record_variant>(m_operation.results()), mode);
    }

    bool on_browse_packet(const endpoint &sender, std::span<std::byte> data)
    {
        return collect_browsed(sender, data, m_browse, m_on_record, m_operation.results(), this->m_alive);
    }
};

}

#endif
