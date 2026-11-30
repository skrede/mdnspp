#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_QUERIES_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_QUERIES_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_query_tc.h"
#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/dns_query_multi.h"
#include "mdnspp/detail/record_cache_slot.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/mdns_options.h"

#include <chrono>
#include <vector>
#include <cstddef>
#include <utility>
#include <variant>
#include <algorithm>
#include <string_view>

namespace mdnspp::detail {

// Known answers of a query (RFC 6762 section 7.1): only records whose remaining TTL exceeds the
// suppression threshold, so stale records are not advertised.
inline std::vector<mdns_record_variant> select_known_answers(const std::vector<cache_entry> &entries,
                                                             double fraction)
{
    std::vector<mdns_record_variant> known_answers;
    for(const auto &e : entries)
    {
        auto threshold = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::duration<double>(e.wire_ttl * fraction));
        if(e.ttl_remaining > threshold)
            known_answers.push_back(e.record);
    }
    return known_answers;
}

// A PTR under reconfirmation is left out: advertising it as a known answer would suppress the answer being awaited
// (RFC 6762 section 7.1).
inline bool names_disputed(const cache_entry &entry, const std::vector<dns_name> &disputed)
{
    const auto *ptr = std::get_if<record_ptr>(&entry.record);
    return ptr && std::ranges::find(disputed, ptr->ptr_name) != disputed.end();
}

inline std::vector<std::vector<std::byte>> build_ptr_query(std::string_view service_type,
                                                           std::vector<cache_entry> cached_ptrs,
                                                           const mdns_options &opts,
                                                           const std::vector<dns_name> &disputed = {})
{
    std::erase_if(cached_ptrs, [&](const cache_entry &entry) { return names_disputed(entry, disputed); });
    auto known_answers = select_known_answers(cached_ptrs, opts.ka_suppression_fraction);
    return build_dns_query_tc(service_type, dns_type::ptr, known_answers, opts.max_query_payload);
}

template <typename Find>
std::vector<mdns_record_variant> known_answers_of(const dns_name &name, dns_type type, Find &find, double fraction)
{
    std::vector<cache_entry> settled;
    for(auto &cached : find(name, type))
    {
        if(!cached.flush_pending)
            settled.push_back(std::move(cached.entry));
    }
    return select_known_answers(settled, fraction);
}

template <typename Find>
void add_question(std::vector<query_question> &questions, const dns_name &name, dns_type type, Find &find,
                  double fraction)
{
    questions.push_back({name, type, known_answers_of(name, type, find, fraction)});
}

// The address records belong to the SRV target, not to the instance name, so they are asked only once an SRV is cached.
template <typename Find>
std::vector<query_question> instance_questions(const dns_name &instance, Find &find, double fraction)
{
    std::vector<query_question> questions;
    add_question(questions, instance, dns_type::srv, find, fraction);
    add_question(questions, instance, dns_type::txt, find, fraction);
    auto srvs = records_of<record_srv>(instance, dns_type::srv, find);
    if(srvs.empty())
        return questions;
    const auto &anchor = std::get<record_srv>(std::ranges::min_element(srvs, srv_precedes)->entry.record);
    add_question(questions, anchor.srv_name, dns_type::a, find, fraction);
    add_question(questions, anchor.srv_name, dns_type::aaaa, find, fraction);
    return questions;
}

}

#endif
