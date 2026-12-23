#ifndef HPP_GUARD_MDNSPP_GATE_HELPERS_H
#define HPP_GUARD_MDNSPP_GATE_HELPERS_H

#include "metadata.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/service_info.h"
#include "mdnspp/basic_querier.h"
#include "mdnspp/query_options.h"
#include "mdnspp/basic_observer.h"
#include "mdnspp/socket_options.h"
#include "mdnspp/monitor_options.h"
#include "mdnspp/service_options.h"
#include "mdnspp/observer_options.h"
#include "mdnspp/resolved_service.h"
#include "mdnspp/basic_service_server.h"
#include "mdnspp/basic_service_monitor.h"
#include "mdnspp/basic_service_discovery.h"

#include "mdnspp/detail/dns_query.h"

#include "support/service_responses.h"

#include "mdnspp/testing/test_clock.h"
#include "mdnspp/testing/mock_policy.h"

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>
#include <algorithm>
#include <string_view>
#include <system_error>

inline constexpr uint16_t response_flags = 0x8400;
inline constexpr uint16_t mdns_port = 5353;

inline std::vector<std::byte> with_flags(std::vector<std::byte> packet, uint16_t flags)
{
    packet[2] = static_cast<std::byte>(flags >> 8);
    packet[3] = static_cast<std::byte>(flags & 0xFFU);
    return packet;
}

inline mdnspp::service_info gate_service(std::string_view instance)
{
    mdnspp::service_info info;
    info.service_name = std::string(instance) + "._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "gate.local.";
    info.port = 8080;
    info.addresses = {mdnspp::make_ip_address("192.0.2.1")};
    return info;
}

inline std::vector<std::byte> service_response(std::string_view instance)
{
    return mdnspp::test_support::build_dns_response(gate_service(instance), mdnspp::dns_type::ptr,
                                                    mdnspp::service_options{});
}

inline std::vector<std::byte> service_query()
{
    return mdnspp::detail::build_dns_query("_http._tcp.local.", mdnspp::dns_type::ptr);
}

inline std::size_t count_instance(const std::vector<mdnspp::mdns_record_variant> &records, std::string_view instance)
{
    return static_cast<std::size_t>(std::ranges::count_if(records, [instance](const mdnspp::mdns_record_variant &rec)
    {
        const auto *ptr = std::get_if<mdnspp::record_ptr>(&rec);
        return ptr != nullptr && ptr->ptr_name.find(instance) != mdnspp::dns_name::npos;
    }));
}

template <typename Rig>
void feed(Rig &rig, std::vector<std::byte> packet, mdnspp::recv_metadata meta)
{
    rig.peer.socket().inject_receive(std::move(meta), std::move(packet));
    rig.ex.drain_posted();
}

template <typename Rig>
void feed(Rig &rig, std::vector<std::byte> packet)
{
    feed(rig, std::move(packet), rig.peer.socket().default_metadata());
}

struct querier_rig
{
    explicit querier_rig(mdnspp::response_mode mode = mdnspp::response_mode::multicast,
                         mdnspp::socket_options sock = {})
        : ex{}
        , peer{ex, mdnspp::query_options{.silence_timeout = std::chrono::milliseconds{500}}, std::move(sock)}
    {
        peer.async_query(
            "_http._tcp.local.", mdnspp::dns_type::ptr,
            [](std::error_code, std::vector<mdnspp::mdns_record_variant>) {}, mode);
    }

    std::size_t reported(std::string_view instance) const { return count_instance(peer.results(), instance); }

    mdnspp::testing::mock_executor ex;
    mdnspp::basic_querier<mdnspp::testing::mock_policy> peer;
};

struct observer_rig
{
    observer_rig()
        : records{}
        , ex{}
        , peer{ex,
               mdnspp::observer_options{
                   .on_record = [this](const mdnspp::endpoint &, const mdnspp::mdns_record_variant &rec)
                   { records.push_back(rec); }}}
    {
        peer.async_observe();
    }

    std::size_t reported(std::string_view instance) const { return count_instance(records, instance); }

    std::vector<mdnspp::mdns_record_variant> records;
    mdnspp::testing::mock_executor ex;
    mdnspp::basic_observer<mdnspp::testing::mock_policy> peer;
};

struct monitor_rig
{
    explicit monitor_rig(mdnspp::socket_options sock = {})
        : clock_scope{}
        , found{}
        , ex{}
        , peer{ex, mdnspp::monitor_options{.on_found = [this](const mdnspp::resolved_service &svc)
          {
              found.push_back(svc.instance_name.str());
          }}, std::move(sock)}
    {
        peer.watch("_http._tcp.local.");
        peer.async_start();
        ex.drain_posted();
    }

    std::size_t reported(std::string_view instance) const
    {
        return static_cast<std::size_t>(std::ranges::count_if(found, [instance](const std::string &name)
        {
            return name.starts_with(instance);
        }));
    }

    mdnspp::testing::scoped_test_clock clock_scope;
    std::vector<std::string> found;
    mdnspp::testing::mock_executor ex;
    mdnspp::basic_service_monitor<mdnspp::testing::mock_policy, mdnspp::testing::test_clock> peer;
};

struct discovery_rig
{
    discovery_rig()
        : ex{}
        , peer{ex, mdnspp::query_options{.silence_timeout = std::chrono::milliseconds{500}}}
    {
        peer.async_discover("_http._tcp.local.", [](std::error_code, std::vector<mdnspp::mdns_record_variant>) {});
    }

    std::size_t reported(std::string_view instance) const { return count_instance(peer.results(), instance); }

    mdnspp::testing::mock_executor ex;
    mdnspp::basic_service_discovery<mdnspp::testing::mock_policy> peer;
};

struct server_rig
{
    explicit server_rig(mdnspp::service_options opts = {}, mdnspp::socket_options sock = {})
        : ex{}
        , peer{ex, gate_service("Gate"), std::move(opts), std::move(sock)}
    {
        peer.async_start();
        for(uint32_t i = 0; i < 4; ++i)
            peer.timer().fire();
        mdnspp::testing::test_clock::advance(std::chrono::seconds{1});
        peer.timer().fire();
        mdnspp::testing::test_clock::advance(std::chrono::seconds{1});
        peer.socket().clear_sent();
    }

    mdnspp::testing::mock_executor ex;
    mdnspp::basic_service_server<mdnspp::testing::mock_policy> peer;
};

#endif
