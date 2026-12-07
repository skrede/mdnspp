#ifndef HPP_GUARD_MDNSPP_SERVER_DETAIL_PACKER_HELPERS_H
#define HPP_GUARD_MDNSPP_SERVER_DETAIL_PACKER_HELPERS_H

#include "response_helpers.h"

#include "mdnspp/detail/response_packer.h"
#include "mdnspp/detail/dns_service_records.h"

#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <string_view>

inline server_record sized_record(std::string_view owner, dns_type type, std::size_t total_bytes,
                                  bool shared = false)
{
    auto name = encode_dns_name(owner).value();
    std::vector<std::byte> rdata(total_bytes - name.size() - 10, std::byte{0x41});
    return server_record{std::move(name), type, std::move(rdata), 120, shared};
}

inline std::vector<server_record> address_set(std::string_view owner, std::size_t members)
{
    std::vector<server_record> set;
    for(std::size_t i = 0; i < members; ++i)
        set.push_back(server_record{encode_dns_name(owner).value(), dns_type::a, std::vector<std::byte>(4), 120, false});
    return set;
}

inline std::vector<std::byte> question_bytes(std::size_t bytes)
{
    return std::vector<std::byte>(bytes, std::byte{0x01});
}

inline uint16_t flags_of(const std::vector<std::byte> &packet)
{
    return read_u16_be(packet.data() + 2);
}

inline uint16_t ancount_of(const std::vector<std::byte> &packet)
{
    return read_u16_be(packet.data() + 6);
}

inline uint16_t arcount_of(const std::vector<std::byte> &packet)
{
    return read_u16_be(packet.data() + 10);
}

#endif
