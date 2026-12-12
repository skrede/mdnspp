#ifndef HPP_GUARD_MDNSPP_SERVER_HELPERS_H
#define HPP_GUARD_MDNSPP_SERVER_HELPERS_H

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/mdns_error.h"
#include "mdnspp/service_info.h"
#include "mdnspp/socket_options.h"
#include "mdnspp/service_options.h"
#include "mdnspp/basic_service_server.h"

#include "mdnspp/detail/dns_wire.h"

#include "mdnspp/testing/test_clock.h"
#include "mdnspp/testing/mock_policy.h"

#include "support/wire_bytes.h"
#include "support/service_responses.h"

#include <span>
#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <optional>

using mdnspp::dns_type;
using mdnspp::test_support::read_u16_be;
using mdnspp::test_support::build_dns_response;

inline mdnspp::service_info make_test_service()
{
    mdnspp::service_info info;
    info.service_name = "MyService._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "myhost.local.";
    info.port = 8080;
    info.priority = 0;
    info.weight = 0;
    info.addresses = {mdnspp::make_ip_address("192.168.1.10")};
    info.txt_records = {mdnspp::service_txt{"path", "/api"}, mdnspp::service_txt{"ver", std::nullopt}};
    return info;
}

inline std::vector<mdnspp::mdns_record_variant> parse_response(const std::vector<std::byte> &pkt)
{
    std::vector<mdnspp::mdns_record_variant> records;
    mdnspp::detail::walk_dns_frame(std::span<const std::byte>(pkt), mdnspp::endpoint{},
                                   [&](mdnspp::mdns_record_variant rv) { records.push_back(std::move(rv)); });
    return records;
}

inline mdnspp::service_info make_test_info()
{
    mdnspp::service_info info;
    info.service_name = "MyService._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "myhost.local.";
    info.port = 8080;
    info.priority = 0;
    info.weight = 0;
    info.addresses = {mdnspp::make_ip_address("192.168.1.10")};
    info.txt_records = {mdnspp::service_txt{"path", "/api"}};
    return info;
}

inline std::vector<std::byte> make_ptr_query(std::string_view service_type)
{
    return mdnspp::detail::build_dns_query(service_type, dns_type::ptr);
}

// Probing takes four timer fires: the initial delay, probes two and three, then the conflict window. A second passes
// before each further announcement and after the last, so every round and the first query escape the multicast limit.
inline void advance_to_live(mdnspp::basic_service_server<mdnspp::testing::mock_policy> &server,
                            uint32_t announce_count = 2)
{
    for(uint32_t i = 0; i < 4; ++i)
        server.timer().fire();

    for(uint32_t i = 1; i < announce_count; ++i)
    {
        mdnspp::testing::test_clock::advance(std::chrono::seconds{1});
        server.timer().fire();
    }

    mdnspp::testing::test_clock::advance(std::chrono::seconds{1});
}

inline std::vector<std::byte> make_conflict_response(const mdnspp::service_info &info)
{
    auto other = info;
    other.port = static_cast<uint16_t>(info.port + 1);
    return build_dns_response(other, dns_type::srv, mdnspp::service_options{});
}

inline bool is_goodbye_packet(const std::vector<std::byte> &pkt)
{
    if(pkt.size() < 12)
        return false;

    bool has_records = false;
    bool all_zero_ttl = true;
    mdnspp::detail::walk_dns_frame(std::span<const std::byte>(pkt), mdnspp::endpoint{},
                                   [&](mdnspp::mdns_record_variant rv)
                                   {
                                       has_records = true;
                                       std::visit(
                                           [&](const auto &rec)
                                           {
                                               if(rec.ttl != 0)
                                                   all_zero_ttl = false;
                                           },
                                           rv);
                                   });
    return has_records && all_zero_ttl;
}

inline uint32_t count_goodbye_packets(const std::vector<mdnspp::testing::sent_packet> &packets)
{
    uint32_t count = 0;
    for(const auto &sp : packets)
    {
        if(is_goodbye_packet(sp.data))
            ++count;
    }
    return count;
}

#endif
