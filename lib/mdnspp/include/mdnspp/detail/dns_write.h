#ifndef HPP_GUARD_MDNSPP_DETAIL_DNS_WRITE_H
#define HPP_GUARD_MDNSPP_DETAIL_DNS_WRITE_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/dns_read.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/address_encode.h"

#include "mdnspp/mdns_error.h"
#include "mdnspp/service_info.h"

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <algorithm>

namespace mdnspp::detail {

// RFC 2181 section 8: a TTL is at most 2^31 - 1; a receiver treats a value with the top bit set as zero.
inline constexpr uint32_t max_wire_ttl = 0x7FFFFFFFu;

inline uint32_t wire_ttl(std::chrono::seconds ttl, uint32_t cap = max_wire_ttl)
{
    auto limit = static_cast<std::chrono::seconds::rep>((std::min)(cap, max_wire_ttl));
    return static_cast<uint32_t>(std::clamp<std::chrono::seconds::rep>(ttl.count(), 0, limit));
}

// Callers resolve name-encoding failures first; the guard only protects packet structure against an empty owner
// name or rdata over the uint16_t RDLENGTH limit. Returns whether the record was written, so a header count can
// follow what the packet holds.
inline bool append_dns_rr(std::vector<std::byte> &buf,
                          const std::vector<std::byte> &name,
                          dns_type rtype,
                          uint32_t ttl,
                          const std::vector<std::byte> &rdata,
                          bool cache_flush = false)
{
    if(name.empty() || rdata.size() > UINT16_MAX)
        return false;
    buf.insert(buf.end(), name.begin(), name.end());
    push_u16_be(buf, detail::to_underlying(rtype));
    push_u16_be(buf, cache_flush ? uint16_t{0x8001} : uint16_t{0x0001});
    push_u32_be(buf, ttl);
    push_u16_be(buf, static_cast<uint16_t>(rdata.size()));
    buf.insert(buf.end(), rdata.begin(), rdata.end());
    return true;
}

// RFC 6763 §6.1: an entry over 255 bytes is skipped, and an empty TXT record is one zero-length string, never
// RDLENGTH 0.
inline std::vector<std::byte> encode_txt_records(const std::vector<mdnspp::service_txt> &entries)
{
    std::vector<std::byte> result;
    for(const auto &entry : entries)
    {
        std::string s = entry.key;
        if(entry.value.has_value())
        {
            s += '=';
            s += *entry.value;
        }
        if(s.size() > 255)
            continue;
        auto len = static_cast<uint8_t>(s.size());
        result.push_back(static_cast<std::byte>(len));
        for(size_t i = 0; i < len; ++i)
            result.push_back(static_cast<std::byte>(static_cast<uint8_t>(s[i])));
    }
    if(result.empty())
        result.push_back(std::byte{0x00});
    return result;
}

}

#endif
