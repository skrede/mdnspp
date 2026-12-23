#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_QUERIES_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_QUERIES_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_query_tc.h"
#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/dns_query_multi.h"
#include "mdnspp/detail/record_cache_slot.h"
#include "mdnspp/detail/record_cache_access.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/record_cache.h"

#include <chrono>
#include <vector>
#include <cstddef>
#include <utility>
#include <variant>
#include <iterator>
#include <algorithm>
#include <functional>
#include <string_view>

namespace mdnspp::detail {

// Known answers of a query (RFC 6762 section 7.1): only records whose remaining TTL exceeds the
// suppression threshold, so stale records are not advertised.
inline bool above_suppression_threshold(const cache_entry &e, double fraction)
{
    auto threshold = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::duration<double>(e.wire_ttl * fraction));
    return e.ttl_remaining > threshold;
}

inline std::vector<mdns_record_variant> select_known_answers(const std::vector<cache_entry> &entries,
                                                             const mdns_options &opts)
{
    std::vector<std::reference_wrapper<const cache_entry>> kept;
    std::ranges::copy_if(entries, std::back_inserter(kept), [&](const cache_entry &e) {
        return above_suppression_threshold(e, opts.ka_suppression_fraction);
    });
    if(opts.max_known_answers != 0 && kept.size() > opts.max_known_answers)
    {
        std::ranges::stable_sort(kept, std::ranges::greater{}, [](const cache_entry &e) { return e.ttl_remaining; });
        kept.erase(kept.begin() + static_cast<std::ptrdiff_t>(opts.max_known_answers), kept.end());
    }
    std::vector<mdns_record_variant> known_answers;
    known_answers.reserve(kept.size());
    for(const cache_entry &e : kept)
        known_answers.push_back(e.record);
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
    auto known_answers = select_known_answers(cached_ptrs, opts);
    return build_dns_query_tc(service_type, dns_type::ptr, known_answers, opts.max_query_payload);
}

template <typename Clock>
std::vector<std::vector<std::byte>> ptr_query_packets(const record_cache<Clock> &cache, std::string_view service_type,
                                                      const std::vector<dns_name> &disputed,
                                                      const mdns_options &opts)
{
    return build_ptr_query(service_type, cache.find(dns_name(service_type), dns_type::ptr), opts, disputed);
}

template <typename Find>
std::vector<mdns_record_variant> known_answers_of(const dns_name &name, dns_type type, Find &find,
                                                  const mdns_options &opts)
{
    std::vector<cache_entry> settled;
    for(auto &cached : find(name, type))
    {
        if(!cached.flush_pending)
            settled.push_back(std::move(cached.entry));
    }
    return select_known_answers(settled, opts);
}

template <typename Find>
void add_question(std::vector<query_question> &questions, const dns_name &name, dns_type type, Find &find,
                  const mdns_options &opts)
{
    questions.push_back({name, type, known_answers_of(name, type, find, opts)});
}

// The address records belong to the SRV target, not to the instance name, so they are asked only once an SRV is cached.
template <typename Find>
std::vector<query_question> instance_questions(const dns_name &instance, Find &find, const mdns_options &opts)
{
    std::vector<query_question> questions;
    add_question(questions, instance, dns_type::srv, find, opts);
    add_question(questions, instance, dns_type::txt, find, opts);
    auto srvs = records_of<record_srv>(instance, dns_type::srv, find);
    if(srvs.empty())
        return questions;
    const auto &anchor = std::get<record_srv>(std::ranges::min_element(srvs, srv_precedes)->entry.record);
    add_question(questions, anchor.srv_name, dns_type::a, find, opts);
    add_question(questions, anchor.srv_name, dns_type::aaaa, find, opts);
    return questions;
}

template <typename Clock>
std::vector<std::vector<std::byte>> instance_query_packets(const record_cache<Clock> &cache, const dns_name &instance,
                                                           const mdns_options &opts)
{
    auto find = [&cache](const dns_name &name, dns_type type)
    {
        return record_cache_access<Clock>::lookup(cache, name, type);
    };
    return build_multi_query(instance_questions(instance, find, opts), opts.max_query_payload);
}

}

#endif
