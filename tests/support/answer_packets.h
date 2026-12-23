#ifndef HPP_GUARD_MDNSPP_SUPPORT_ANSWER_PACKETS_H
#define HPP_GUARD_MDNSPP_SUPPORT_ANSWER_PACKETS_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/server_response_aggregation.h"

#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <vector>
#include <cstddef>

namespace mdnspp::test_support {

inline detail::answer_plan plan_for_query(dns_type qtype)
{
    detail::answer_plan plan;
    const bool any = qtype == dns_type::any;
    plan.ptr = any || qtype == dns_type::ptr;
    plan.srv = any || qtype == dns_type::srv;
    plan.txt = any || qtype == dns_type::txt;
    plan.a = any || qtype == dns_type::a;
    plan.aaaa = any || qtype == dns_type::aaaa;
    return plan;
}

inline std::vector<std::byte> first_answer_packet(const service_info &info, dns_type qtype,
                                                  const service_options &opts)
{
    detail::response_header_options hdr;
    hdr.include_nsec = false;
    auto packed = detail::build_answer_packets(info, plan_for_query(qtype), opts, hdr);
    return packed.packets.empty() ? std::vector<std::byte>{} : packed.packets.front();
}

}

#endif
