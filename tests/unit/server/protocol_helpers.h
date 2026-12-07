#ifndef HPP_GUARD_MDNSPP_SERVER_PROTOCOL_HELPERS_H
#define HPP_GUARD_MDNSPP_SERVER_PROTOCOL_HELPERS_H

#include "helpers.h"

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>

inline service_info make_large_txt_service(std::size_t txt_bytes)
{
    service_info info = make_test_info();
    info.txt_records.clear();
    constexpr std::size_t entry_bytes = 255;
    for(std::size_t i = 0; i * entry_bytes < txt_bytes; ++i)
        info.txt_records.push_back(service_txt{"k" + std::to_string(i), std::string(250, 'x')});
    return info;
}

inline uint16_t flags_of(const std::vector<std::byte> &packet)
{
    return read_u16_be(packet, 2);
}

inline uint16_t ancount_of(const std::vector<std::byte> &packet)
{
    return read_u16_be(packet, 6);
}

inline uint16_t nscount_of(const std::vector<std::byte> &packet)
{
    return read_u16_be(packet, 8);
}

inline uint16_t arcount_of(const std::vector<std::byte> &packet)
{
    return read_u16_be(packet, 10);
}

#endif
