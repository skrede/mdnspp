#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_RECORDS_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_RECORDS_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/dns_service_records.h"
#include "mdnspp/detail/server_enumeration_match.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <optional>
#include <algorithm>
#include <string_view>

namespace mdnspp::detail {

struct server_record
{
    std::vector<std::byte> owner;
    dns_type rtype;
    std::vector<std::byte> rdata;
    uint32_t ttl;
    bool shared;

    bool operator==(const server_record &) const = default;
};

inline bool same_name_bytes(const std::vector<std::byte> &a, const std::vector<std::byte> &b)
{
    return std::ranges::equal(a, b, [](std::byte x, std::byte y)
    {
        return dns_name::ascii_fold(static_cast<char>(x)) == dns_name::ascii_fold(static_cast<char>(y));
    });
}

inline void add_address_records(std::vector<server_record> &records, const service_wire_records &w,
                                const service_options &opts)
{
    if(!w.rdata_a.empty())
        records.push_back({w.name_hostname, dns_type::a, w.rdata_a, wire_ttl(opts.a_ttl), false});
    if(!w.rdata_aaaa.empty())
        records.push_back({w.name_hostname, dns_type::aaaa, w.rdata_aaaa, wire_ttl(opts.aaaa_ttl), false});
}

inline std::vector<server_record> service_records(const service_wire_records &w, const service_options &opts)
{
    std::vector<server_record> records{
        {w.name_service_type, dns_type::ptr, w.rdata_ptr, wire_ttl(opts.ptr_ttl), true},
        {w.name_service_name, dns_type::srv, w.rdata_srv, wire_ttl(opts.srv_ttl), false},
        {w.name_service_name, dns_type::txt, w.rdata_txt, wire_ttl(opts.txt_ttl), false}};
    add_address_records(records, w, opts);
    return records;
}

inline std::vector<server_record> service_records(const service_info &info, const service_options &opts)
{
    const service_wire_records w = encode_service_records(info);
    if(!w.valid)
        return {};
    return service_records(w, opts);
}

inline std::optional<server_record> subtype_record(std::string_view label, const service_info &info,
                                                   const service_options &opts)
{
    auto owner = encode_dns_name(subtype_owner_name(label, info));
    auto rdata = encode_dns_name(info.service_name);
    if(!owner.has_value() || !rdata.has_value())
        return std::nullopt;
    return server_record{std::move(*owner), dns_type::ptr, std::move(*rdata), wire_ttl(opts.fallback_record_ttl),
                         true};
}

inline std::optional<server_record> enumeration_record(const service_info &info, const service_options &opts)
{
    auto owner = encode_dns_name(meta_query_name);
    auto rdata = encode_dns_name(info.service_type);
    if(!owner.has_value() || !rdata.has_value())
        return std::nullopt;
    return server_record{std::move(*owner), dns_type::ptr, std::move(*rdata), wire_ttl(opts.fallback_record_ttl),
                         true};
}

inline void add_subtype_records(std::vector<server_record> &records, const service_info &info,
                                const service_options &opts)
{
    for(const auto &label : info.subtypes)
    {
        if(auto record = subtype_record(label, info, opts); record.has_value())
            records.push_back(std::move(*record));
    }
}

inline void add_enumeration_record(std::vector<server_record> &records, const service_info &info,
                                   const service_options &opts)
{
    if(auto record = enumeration_record(info, opts); record.has_value())
        records.push_back(std::move(*record));
}

}

#endif
