#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_AUTHORITY_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_AUTHORITY_H

#include "mdnspp/detail/dns_read.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/server_tiebreak.h"

#include "mdnspp/dns_name.h"

#include <span>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <optional>
#include <algorithm>

namespace mdnspp::detail {

struct authority_record
{
    dns_name owner;
    tiebreak_record record;
};

inline bool skip_tiebreak_questions(std::span<const std::byte> data, std::size_t &offset, uint16_t qdcount)
{
    for(uint16_t i = 0; i < qdcount; ++i)
    {
        if(!skip_dns_name(data, offset)) return false;
        if(offset + 4 > data.size()) return false;
        offset += 4;
    }
    return true;
}

inline bool skip_tiebreak_answers(std::span<const std::byte> data, std::size_t &offset, uint16_t ancount)
{
    for(uint16_t i = 0; i < ancount; ++i)
    {
        if(!skip_dns_name(data, offset)) return false;
        if(offset + 10 > data.size()) return false;
        offset += 8;
        uint16_t rdlen = read_u16_be(data.data() + offset);
        offset += 2;
        if(offset + rdlen > data.size()) return false;
        offset += rdlen;
    }
    return true;
}

inline std::optional<std::vector<std::byte>> uncompressed_name(std::span<const std::byte> data, std::size_t offset)
{
    auto target = read_dns_name(data, offset);
    if(!target.has_value()) return std::nullopt;
    auto encoded = encode_dns_name(*target);
    if(!encoded.has_value()) return std::nullopt;
    return std::move(*encoded);
}

// RFC 6762 §8.2.1 compares uncompressed rdata, so the SRV and PTR targets are decompressed and re-encoded. A name
// is read from the packet cut at the end of its own rdata: it cannot run into the next record, while a pointer to
// an earlier name still resolves.
inline std::optional<std::vector<std::byte>>
canonical_rdata(std::span<const std::byte> data, std::size_t offset, uint16_t rtype, uint16_t rdlen)
{
    std::vector<std::byte> rdata;
    auto record = data.first(offset + rdlen);
    if(rtype == to_underlying(dns_type::srv) && rdlen >= 6)
    {
        rdata.assign(data.data() + offset, data.data() + offset + 6);
        auto encoded = uncompressed_name(record, offset + 6);
        if(!encoded.has_value()) return std::nullopt;
        rdata.insert(rdata.end(), encoded->begin(), encoded->end());
    }
    else if(rtype == to_underlying(dns_type::ptr))
    {
        auto encoded = uncompressed_name(record, offset);
        if(!encoded.has_value()) return std::nullopt;
        rdata = std::move(*encoded);
    }
    else
    {
        rdata.assign(data.data() + offset, data.data() + offset + rdlen);
    }
    return rdata;
}

// The class is compared without the cache-flush bit (RFC 6762 §8.2.1).
inline std::optional<authority_record> read_authority_record(std::span<const std::byte> data, std::size_t &offset)
{
    auto owner = read_dns_name(data, offset);
    if(!owner.has_value() || !skip_dns_name(data, offset)) return std::nullopt;
    if(offset + 10 > data.size()) return std::nullopt;
    uint16_t rtype = read_u16_be(data.data() + offset);
    uint16_t rclass = static_cast<uint16_t>(read_u16_be(data.data() + offset + 2) & 0x7FFFu);
    offset += 8;
    uint16_t rdlen = read_u16_be(data.data() + offset);
    offset += 2;
    if(offset + rdlen > data.size()) return std::nullopt;

    auto rdata = canonical_rdata(data, offset, rtype, rdlen);
    if(!rdata.has_value()) return std::nullopt;
    offset += rdlen;
    return authority_record{dns_name{std::move(*owner)}, tiebreak_record{rclass, rtype, std::move(*rdata)}};
}

inline std::vector<authority_record>
read_authority_section(std::span<const std::byte> data, std::size_t &offset, uint16_t nscount)
{
    // The smallest record is a root owner byte and ten fixed bytes, so a forged count cannot reserve past the packet.
    constexpr std::size_t min_record_size = 11;
    std::vector<authority_record> records;
    records.reserve(std::min<std::size_t>(nscount, (data.size() - (std::min)(offset, data.size())) / min_record_size));
    for(uint16_t i = 0; i < nscount; ++i)
    {
        auto record = read_authority_record(data, offset);
        if(!record.has_value()) return {};
        records.push_back(std::move(*record));
    }
    return records;
}

inline std::vector<authority_record> extract_authority_records(std::span<const std::byte> data)
{
    if(data.size() < 12)
        return {};

    uint16_t qdcount = read_u16_be(data.data() + 4);
    uint16_t ancount = read_u16_be(data.data() + 6);
    uint16_t nscount = read_u16_be(data.data() + 8);

    if(nscount == 0)
        return {};

    std::size_t offset = 12;
    if(!skip_tiebreak_questions(data, offset, qdcount) || !skip_tiebreak_answers(data, offset, ancount))
        return {};

    return read_authority_section(data, offset, nscount);
}

}

#endif
