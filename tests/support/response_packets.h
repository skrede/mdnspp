#ifndef HPP_GUARD_MDNSPP_SUPPORT_RESPONSE_PACKETS_H
#define HPP_GUARD_MDNSPP_SUPPORT_RESPONSE_PACKETS_H

#include "mdnspp/detail/dns_record_encode.h"

#include "mdnspp/records.h"

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>
#include <string_view>
#include <initializer_list>

namespace mdnspp::test_support {

inline record_ptr ptr_record(std::string_view type, std::string_view instance, uint32_t ttl, bool flush = false)
{
    record_ptr r;
    r.name = dns_name{std::string{type}};
    r.ptr_name = dns_name{std::string{instance}};
    r.ttl = ttl;
    r.cache_flush = flush;
    return r;
}

inline record_srv srv_record(std::string_view instance, std::string_view host, uint16_t port, uint32_t ttl,
                             bool flush = true)
{
    record_srv r;
    r.name = dns_name{std::string{instance}};
    r.srv_name = dns_name{std::string{host}};
    r.port = port;
    r.ttl = ttl;
    r.cache_flush = flush;
    return r;
}

inline record_a a_record(std::string_view host, std::string_view ipv4, uint32_t ttl, bool flush = true)
{
    record_a r;
    r.name = dns_name{std::string{host}};
    r.address_string = std::string{ipv4};
    r.ttl = ttl;
    r.cache_flush = flush;
    return r;
}

inline record_aaaa aaaa_record(std::string_view host, std::string_view ipv6, uint32_t ttl, bool flush = true)
{
    record_aaaa r;
    r.name = dns_name{std::string{host}};
    r.address_string = std::string{ipv6};
    r.ttl = ttl;
    r.cache_flush = flush;
    return r;
}

inline record_txt txt_record(std::string_view instance, std::vector<service_txt> entries, uint32_t ttl,
                             bool flush = true)
{
    record_txt r;
    r.name = dns_name{std::string{instance}};
    r.entries = std::move(entries);
    r.ttl = ttl;
    r.cache_flush = flush;
    return r;
}

inline std::vector<std::byte> record_rdata(const record_ptr &r) { return *detail::encode_dns_name(r.ptr_name); }

inline std::vector<std::byte> record_rdata(const record_srv &r)
{
    return detail::encode_srv_rdata(r.priority, r.weight, r.port, *detail::encode_dns_name(r.srv_name));
}

inline std::vector<std::byte> record_rdata(const record_a &r) { return *detail::encode_ipv4(r.address_string); }

inline std::vector<std::byte> record_rdata(const record_aaaa &r) { return *detail::encode_ipv6(r.address_string); }

inline std::vector<std::byte> record_rdata(const record_txt &r) { return detail::encode_txt_records(r.entries); }

inline std::vector<std::byte> response_packet(const std::vector<mdns_record_variant> &records)
{
    std::vector<std::byte> packet;
    for(uint16_t field : {uint16_t{0}, uint16_t{0x8400}, uint16_t{0}, static_cast<uint16_t>(records.size()),
                          uint16_t{0}, uint16_t{0}})
        detail::push_u16_be(packet, field);
    for(const mdns_record_variant &rec : records)
    {
        std::visit([&packet](const auto &r)
        {
            detail::append_dns_rr(packet, *detail::encode_dns_name(r.name), r.rtype, r.ttl, record_rdata(r),
                                  r.cache_flush);
        }, rec);
    }
    return packet;
}

inline std::vector<std::vector<std::byte>> one_packet_per_record(const std::vector<mdns_record_variant> &records)
{
    std::vector<std::vector<std::byte>> packets;
    for(const mdns_record_variant &rec : records)
        packets.push_back(response_packet({rec}));
    return packets;
}

}

#endif
