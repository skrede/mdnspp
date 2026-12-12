#ifndef HPP_GUARD_MDNSPP_DETAIL_DNS_QUERY_H
#define HPP_GUARD_MDNSPP_DETAIL_DNS_QUERY_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/dns_read.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/ip_address_ops.h"
#include "mdnspp/detail/dns_record_encode.h"

#include "mdnspp/ip_address.h"
#include "mdnspp/service_info.h"

#include <span>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <string_view>

namespace mdnspp::detail {

// RFC 6762 section 18.1: id 0; flags 0 (standard query); no answers or additional records.
inline void append_query_header(std::vector<std::byte> &packet, uint16_t qdcount, uint16_t nscount)
{
    push_u16_be(packet, 0x0000);
    push_u16_be(packet, 0x0000);
    push_u16_be(packet, qdcount);
    push_u16_be(packet, 0x0000);
    push_u16_be(packet, nscount);
    push_u16_be(packet, 0x0000);
}

inline void append_question(std::vector<std::byte> &packet, const std::vector<std::byte> &name, dns_type qtype,
                            uint16_t qclass)
{
    packet.insert(packet.end(), name.begin(), name.end());
    push_u16_be(packet, detail::to_underlying(qtype));
    push_u16_be(packet, qclass);
}

inline void set_ancount(std::vector<std::byte> &packet, uint16_t ancount)
{
    packet[6] = static_cast<std::byte>(static_cast<uint8_t>(ancount >> 8));
    packet[7] = static_cast<std::byte>(static_cast<uint8_t>(ancount & 0xFF));
}

inline void set_nscount(std::vector<std::byte> &packet, uint16_t nscount)
{
    packet[8] = static_cast<std::byte>(static_cast<uint8_t>(nscount >> 8));
    packet[9] = static_cast<std::byte>(static_cast<uint8_t>(nscount & 0xFF));
}

// An empty packet means the name failed to encode. The QU bit is bit 15 of QCLASS (RFC 6762 section 5.4).
inline std::vector<std::byte> build_dns_query(std::string_view name, dns_type qtype,
                                              response_mode mode = response_mode::multicast)
{
    std::vector<std::byte> packet;
    packet.reserve(12 + 256 + 4);
    append_query_header(packet, 1, 0);
    auto encoded = encode_dns_name(name);
    if(!encoded.has_value())
        return {};
    append_question(packet, *encoded, qtype, mode == response_mode::unicast ? uint16_t{0x8001} : uint16_t{0x0001});
    return packet;
}

// The proposed unique record set of a probe, used for tiebreaking (RFC 6762 section 8.2.1).
struct proposed_record
{
    std::vector<std::byte> owner;
    dns_type rtype{dns_type::none};
    std::vector<std::byte> rdata;
};

inline void append_proposed_addresses(std::vector<proposed_record> &records, std::span<const ip_address> addresses,
                                      const std::vector<std::byte> &host)
{
    for(const ip_address &address : addresses)
        records.push_back({host, address_record_type(address.family), encode_address_rdata(address)});
}

// Empty when a name fails to encode.
inline std::vector<proposed_record> build_proposed_records(const service_info &info)
{
    auto name_service = encode_dns_name(info.service_name);
    auto name_host = encode_dns_name(info.hostname);
    if(!name_service.has_value() || !name_host.has_value())
        return {};
    std::vector<proposed_record> records;
    records.reserve(4);
    records.push_back(
        {*name_service, dns_type::srv, encode_srv_rdata(info.priority, info.weight, info.port, *name_host)});
    records.push_back({*name_service, dns_type::txt, encode_txt_records(info.txt_records)});
    if(owns_host(info))
        append_proposed_addresses(records, unique_addresses(info.addresses), *name_host);
    return records;
}

inline void append_probe_authority(std::vector<std::byte> &packet, const std::vector<proposed_record> &proposed,
                                   uint32_t ttl)
{
    uint16_t written = 0;
    for(const auto &rec : proposed)
    {
        if(append_dns_rr(packet, rec.owner, rec.rtype, ttl, rec.rdata))
            ++written;
    }
    set_nscount(packet, written);
}

// RFC 6762 section 8.1: every proposed unique name is asked with QTYPE ANY, with the QU bit when the mode is
// unicast; the Authority section carries the full proposed record set for simultaneous-probe tiebreaking
// (section 8.2.1). The hostname is asked only when this service owns its host records.
inline std::vector<std::byte> build_probe_query(const service_info &info,
                                                uint32_t probe_authority_ttl = 120,
                                                response_mode mode = response_mode::unicast)
{
    auto name_service = encode_dns_name(info.service_name);
    auto name_host = encode_dns_name(info.hostname);
    if(!name_service.has_value() || !name_host.has_value())
        return {};
    auto proposed = build_proposed_records(info);
    if(proposed.empty())
        return {};
    std::vector<std::byte> packet;
    packet.reserve(12 + name_service->size() + name_host->size() + 8 + proposed.size() * 32);
    const bool ask_host = owns_host(info);
    append_query_header(packet, static_cast<uint16_t>(ask_host ? 2 : 1), 0);
    const uint16_t qclass = mode == response_mode::unicast ? uint16_t{0x8001} : uint16_t{0x0001};
    append_question(packet, *name_service, dns_type::any, qclass);
    if(ask_host)
        append_question(packet, *name_host, dns_type::any, qclass);
    append_probe_authority(packet, proposed, probe_authority_ttl);
    return packet;
}

// The DNS payload of build_probe_query, also counting a record whose rdata it cannot write; 0 when a name fails to
// encode.
inline std::size_t probe_payload_size(const service_info &info)
{
    auto name_service = encode_dns_name(info.service_name);
    auto name_host = encode_dns_name(info.hostname);
    const auto proposed = build_proposed_records(info);
    if(!name_service.has_value() || !name_host.has_value() || proposed.empty())
        return 0;
    std::size_t size = 12 + name_service->size() + 4;
    if(owns_host(info))
        size += name_host->size() + 4;
    for(const proposed_record &rec : proposed)
        size += rec.owner.size() + 10 + rec.rdata.size();
    return size;
}

}

#endif
