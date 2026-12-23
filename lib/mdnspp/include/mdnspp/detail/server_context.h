#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_CONTEXT_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_CONTEXT_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_frame.h"
#include "mdnspp/detail/qu_history.h"
#include "mdnspp/detail/policy_clock.h"
#include "mdnspp/detail/server_records.h"
#include "mdnspp/detail/transport_traits.h"
#include "mdnspp/detail/interface_resolve.h"
#include "mdnspp/detail/multicast_history.h"
#include "mdnspp/detail/server_own_history.h"
#include "mdnspp/detail/sibling_membership.h"
#include "mdnspp/detail/advertised_addresses.h"
#include "mdnspp/detail/server_probe_announce.h"
#include "mdnspp/detail/server_response_timer.h"

#include "mdnspp/policy.h"
#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/service_info.h"
#include "mdnspp/conflict_info.h"
#include "mdnspp/service_options.h"
#include "mdnspp/network_interface.h"

#include <span>
#include <atomic>
#include <chrono>
#include <memory>
#include <random>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <optional>
#include <string_view>
#include <system_error>

namespace mdnspp::detail {

inline std::vector<mdns_record_variant> parse_answer_records(std::span<const std::byte> data)
{
    std::vector<mdns_record_variant> records;
    walk_dns_frame(data, endpoint{}, [&](mdns_record_variant rv)
    {
        records.push_back(std::move(rv));
    });
    return records;
}

// Delayed responses run on their own timer: an update announcement burst can overlap a pending delayed
// response while live, and a shared timer would let the announcement's expires_after cancel the response.
template <policy_like P>
class server_context
{
public:
    using executor_type = typename P::executor_type;
    using socket_type = typename P::socket_type;
    using timer_type = typename P::timer_type;

    server_context(executor_type ex, service_info service, service_options options, interface_binding bound_to,
                   socket_type &socket, const endpoint &multicast, const mdns_options &mdns,
                   const std::atomic<bool> &stopped_flag, const std::shared_ptr<bool> &alive,
                   qu_history<policy_clock_t<P>> &history, std::shared_ptr<sibling_records> registry,
                   std::size_t element)
        : response_timer(ex, alive)
        , delay_timer(ex)
        , tc_timer(ex)
        , info(std::move(service))
        , opts(std::move(options))
        , rng(std::random_device{}())
        , binding(std::move(bound_to))
        , pa_state()
        , siblings(std::move(registry), element)
        , own_history()
        , announced()
        , multicasts()
        , mdns_opts(mdns)
        , m_socket(socket)
        , m_multicast(multicast)
        , m_stopped(stopped_flag)
        , m_alive(alive)
        , m_history(history)
    {
    }

    bool stopped() const noexcept { return m_stopped.load(std::memory_order_acquire); }

    bool answers_queries() const noexcept
    {
        const server_state state = pa_state.state;
        return state == server_state::live || (state == server_state::announcing && opts.respond_while_announcing);
    }

    // A backend may run a completion it queued before the server was destroyed, so the handler runs only while
    // the server's token is alive.
    template <typename Handler>
    void wait(timer_type &timer, std::chrono::milliseconds delay, Handler handler)
    {
        timer.expires_after(delay);
        timer.async_wait(
            [guard = std::weak_ptr<bool>(m_alive), handler = std::move(handler)](std::error_code ec) mutable
            {
                if(ec || guard.expired())
                    return;
                handler();
            });
    }

    qu_history<policy_clock_t<P>> &history() noexcept { return m_history; }

    uint16_t multicast_port() const noexcept { return m_multicast.port; }

    void report_error(std::error_code ec, std::string_view context)
    {
        if(ec && opts.on_error)
            opts.on_error(ec, context);
    }

    void report_oversize(uint32_t records)
    {
        if(records > 0)
            report_error(std::make_error_code(std::errc::message_size), "record too large to send");
    }

    void send_to(response_mode mode, const endpoint &sender, std::span<const std::byte> packet,
                 std::string_view context)
    {
        std::error_code ec;
        if(mode == response_mode::unicast)
            m_socket.send(sender, packet, ec);
        else
            m_socket.send(m_multicast, packet, ec);
        report_error(ec, context);
    }

    // RFC 6762 section 6.2: advertised addresses must be valid on the announcing link.
    void resolve_auto_addresses()
    {
        if(!owns_host(info) || !info.auto_address)
            return;
        std::error_code ec;
        const std::vector<network_interface> interfaces = enumerate_interfaces(ec);
        if(ec)
        {
            report_error(ec, "interface enumeration");
            return;
        }
        const announcing_link link =
            select_announcing_link(interfaces, binding, bound_interface_index(m_socket), m_multicast, ec);
        report_error(ec, "egress interface lookup");
        resolve_advertised_addresses(binding, link, info);
    }

    server_response_timer<P> response_timer;
    timer_type delay_timer;
    timer_type tc_timer;
    service_info info;
    service_options opts;
    std::mt19937 rng;
    interface_binding binding;
    probe_announce_state pa_state;
    sibling_membership siblings;
    announced_history<policy_clock_t<P>> own_history;
    std::vector<server_record> announced;
    multicast_history<policy_clock_t<P>> multicasts;
    const mdns_options &mdns_opts;

private:
    socket_type &m_socket;
    const endpoint &m_multicast;
    const std::atomic<bool> &m_stopped;
    const std::shared_ptr<bool> &m_alive;
    qu_history<policy_clock_t<P>> &m_history;
};

}

#endif
