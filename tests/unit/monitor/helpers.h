#ifndef HPP_GUARD_MDNSPP_MONITOR_HELPERS_H
#define HPP_GUARD_MDNSPP_MONITOR_HELPERS_H

#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"
#include "mdnspp/basic_service_monitor.h"

#include "mdnspp/detail/dns_wire.h"

#include "support/service_responses.h"

#include "mdnspp/testing/test_clock.h"
#include "mdnspp/testing/mock_policy.h"

#include <array>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <string_view>

using mdnspp::testing::mock_policy;
using mdnspp::testing::test_clock;
using mdnspp::testing::mock_executor;

using test_monitor = mdnspp::basic_service_monitor<mock_policy, test_clock>;

inline mdnspp::service_options make_uniform_opts(uint32_t ttl)
{
    mdnspp::service_options opts;
    auto s = std::chrono::seconds{ttl};
    opts.ptr_ttl    = s;
    opts.srv_ttl    = s;
    opts.txt_ttl    = s;
    opts.a_ttl      = s;
    opts.aaaa_ttl   = s;
    opts.fallback_record_ttl = s;
    return opts;
}

inline std::vector<std::byte> make_ptr_packet(const std::string &service_type,
                                       const std::string &instance_name,
                                       const std::string &hostname,
                                       const std::string &ipv4,
                                       uint32_t ttl = 4500)
{
    mdnspp::service_info info;
    info.service_type = service_type;
    info.service_name = instance_name;
    info.hostname     = hostname;
    info.port         = 8080;
    info.addresses    = {mdnspp::make_ip_address(ipv4)};
    return mdnspp::test_support::build_dns_response(info, mdnspp::dns_type::ptr, make_uniform_opts(ttl));
}

inline std::vector<std::byte> make_srv_packet(const std::string &instance_name,
                                       const std::string &hostname,
                                       uint16_t port = 8080,
                                       uint32_t ttl  = 4500)
{
    mdnspp::service_info info;
    info.service_type = "_http._tcp.local";
    info.service_name = instance_name;
    info.hostname     = hostname;
    info.port         = port;
    info.addresses    = {mdnspp::make_ip_address("1.2.3.4")};
    return mdnspp::test_support::build_dns_response(info, mdnspp::dns_type::srv, make_uniform_opts(ttl));
}

inline std::vector<std::byte> make_a_packet(const std::string &service_type,
                                     const std::string &instance_name,
                                     const std::string &hostname,
                                     const std::string &ipv4,
                                     uint32_t ttl = 4500)
{
    mdnspp::service_info info;
    info.service_type = service_type;
    info.service_name = instance_name;
    info.hostname     = hostname;
    info.port         = 8080;
    info.addresses    = {mdnspp::make_ip_address(ipv4)};
    return mdnspp::test_support::build_dns_response(info, mdnspp::dns_type::a, make_uniform_opts(ttl));
}

inline std::vector<std::byte> make_txt_packet(const std::string &service_type,
                                       const std::string &instance_name,
                                       const std::string &hostname,
                                       const std::vector<mdnspp::service_txt> &txt,
                                       uint32_t ttl = 4500)
{
    mdnspp::service_info info;
    info.service_type  = service_type;
    info.service_name  = instance_name;
    info.hostname      = hostname;
    info.port          = 8080;
    info.txt_records   = txt;
    return mdnspp::test_support::build_dns_response(info, mdnspp::dns_type::txt, make_uniform_opts(ttl));
}

inline std::vector<std::byte> make_single_record_packet(std::string_view owner, mdnspp::dns_type type,
                                                        const std::vector<std::byte> &rdata, uint32_t ttl = 4500)
{
    std::vector<std::byte> packet;
    // RFC 1035 section 4.1.1 header: ID, flags (QR and AA), QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT.
    for(uint16_t field : std::array<uint16_t, 6>{0, 0x8400, 0, 1, 0, 0})
        mdnspp::detail::push_u16_be(packet, field);
    mdnspp::detail::append_dns_rr(packet, *mdnspp::detail::encode_dns_name(owner), type, ttl, rdata);
    return packet;
}

inline mdnspp::endpoint default_sender()
{
    mdnspp::endpoint ep;
    ep.address = "224.0.0.251";
    ep.port    = 5353;
    return ep;
}

inline mdnspp::endpoint second_sender()
{
    mdnspp::endpoint ep;
    ep.address = "192.0.2.20";
    ep.port    = 5353;
    return ep;
}

#endif
