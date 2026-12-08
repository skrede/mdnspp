#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_OWN_RDATA_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_OWN_RDATA_H

#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/parse_txt.h"
#include "mdnspp/detail/ip_address_ops.h"
#include "mdnspp/detail/dns_record_encode.h"

#include "mdnspp/records.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/service_info.h"

#include <span>
#include <vector>
#include <cstddef>
#include <utility>
#include <algorithm>

namespace mdnspp::detail {

struct own_rdata
{
    std::vector<std::byte> txt;
    std::vector<ip_address> addresses;
};

inline own_rdata encode_own_rdata(const service_info &info)
{
    own_rdata ours{encode_txt_records(info.txt_records), {}};
    if(owns_host(info))
        ours.addresses = info.addresses;
    return ours;
}

inline bool owns_address(std::span<const ip_address> ours, address_family family, std::span<const std::byte> rdata)
{
    return std::ranges::any_of(ours, [&](const ip_address &address)
    {
        return address.family == family && std::ranges::equal(encode_address_rdata(address), rdata);
    });
}

inline bool every_address_known(std::span<const ip_address> known, std::span<const ip_address> ours,
                                 address_family family)
{
    return has_family(ours, family) && std::ranges::all_of(ours, [&](const ip_address &address)
    {
        return address.family != family || std::ranges::find(known, address) != known.end();
    });
}

inline std::vector<service_txt> own_txt_entries(const service_info &info)
{
    auto wire = encode_txt_records(info.txt_records);
    auto parsed = parse::parse_txt_entries(wire, 0, wire.size());
    if(!parsed.has_value())
        return {};
    return std::move(*parsed);
}

}

#endif
