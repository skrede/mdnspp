#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_OWN_RDATA_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_OWN_RDATA_H

#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/parse_txt.h"
#include "mdnspp/detail/address_encode.h"

#include "mdnspp/records.h"
#include "mdnspp/service_info.h"

#include <vector>
#include <cstddef>
#include <utility>

namespace mdnspp::detail {

struct own_rdata
{
    std::vector<std::byte> txt;
    std::vector<std::byte> a;
    std::vector<std::byte> aaaa;
};

inline own_rdata encode_own_rdata(const service_info &info)
{
    own_rdata ours{encode_txt_records(info.txt_records), {}, {}};
    if(!owns_host(info))
        return ours;
    if(info.address_ipv4.has_value())
    {
        if(auto enc = encode_ipv4(*info.address_ipv4); enc.has_value())
            ours.a = std::move(*enc);
    }
    if(info.address_ipv6.has_value())
    {
        if(auto enc = encode_ipv6(*info.address_ipv6); enc.has_value())
            ours.aaaa = std::move(*enc);
    }
    return ours;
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
