#ifndef HPP_GUARD_MDNSPP_DETAIL_BROWSE_SCOPE_H
#define HPP_GUARD_MDNSPP_DETAIL_BROWSE_SCOPE_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/span_lookup.h"
#include "mdnspp/detail/follow_up_needs.h"
#include "mdnspp/detail/record_identity.h"
#include "mdnspp/detail/monitor_interest.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/resolved_service.h"

#include <set>
#include <span>
#include <array>
#include <vector>
#include <variant>
#include <algorithm>

namespace mdnspp::detail {

using record_sources = std::array<std::span<const mdns_record_variant>, 2>;

template <typename Pred>
bool any_source(const record_sources &sources, Pred &&pred)
{
    return std::ranges::any_of(sources, [&pred](std::span<const mdns_record_variant> records) {
        return std::ranges::any_of(records, pred);
    });
}

inline bool typed_by(const dns_name &instance, const dns_name &type)
{
    auto own = service_type_of(instance);
    return own && *own == type;
}

inline bool owner_in_scope(const dns_name &owner, const dns_name &type, const record_sources &sources)
{
    return typed_by(owner, type) || any_source(sources, [&](const mdns_record_variant &rec) {
        const auto *ptr = std::get_if<record_ptr>(&rec);
        return ptr && ptr->name == type && ptr->ptr_name == owner;
    });
}

inline bool target_in_scope(const dns_name &host, const dns_name &type, const record_sources &sources)
{
    return any_source(sources, [&](const mdns_record_variant &rec) {
        const auto *srv = std::get_if<record_srv>(&rec);
        return srv && srv->srv_name == host && owner_in_scope(srv->name, type, sources);
    });
}

inline bool relevant_record(const mdns_record_variant &rec, const dns_name &type, const record_sources &sources,
                            const std::vector<question_key> &pending)
{
    auto key = extract_name_type(rec);
    if(key.name == type || std::ranges::find(pending, question_key{key.name, key.type}) != pending.end())
        return true;
    if(key.type == dns_type::srv || key.type == dns_type::txt)
        return owner_in_scope(key.name, type, sources);
    return (key.type == dns_type::a || key.type == dns_type::aaaa) && target_in_scope(key.name, type, sources);
}

// A response matters to a browse when it carries a record of the browsed name, a record about an instance of it, an
// address of such an instance's target, or the answer to a question the browse asked.
inline bool browse_relevant(const std::vector<mdns_record_variant> &batch, const dns_name &type,
                            const std::vector<mdns_record_variant> &collected,
                            const std::vector<question_key> &pending)
{
    record_sources sources{std::span<const mdns_record_variant>(collected),
                           std::span<const mdns_record_variant>(batch)};
    return std::ranges::any_of(batch, [&](const mdns_record_variant &rec) {
        return relevant_record(rec, type, sources, pending);
    });
}

inline std::set<dns_name> ptr_targets(const span_lookup &lookup, const dns_name &type)
{
    std::set<dns_name> targets;
    for(const auto &cached : lookup.find(type, dns_type::ptr))
        targets.insert(std::get<record_ptr>(cached.entry.record).ptr_name);
    return targets;
}

// An instance name is <Instance>.<Service>.<Domain> (RFC 6763 section 4), so an instance no PTR names still belongs to
// the browse when the labels after its first are the browsed name.
inline std::vector<dns_name> scoped_instances(const span_lookup &lookup, const dns_name &type)
{
    auto named = ptr_targets(lookup, type);
    std::vector<dns_name> scoped;
    for(const auto &instance : lookup.instances())
    {
        if(named.contains(instance) || typed_by(instance, type))
            scoped.push_back(instance);
    }
    return scoped;
}

inline std::vector<resolved_service> browse_results(std::span<const mdns_record_variant> records,
                                                    const dns_name &type)
{
    span_lookup lookup{records};
    auto instances = scoped_instances(lookup, type);
    std::set<dns_name> scoped(instances.begin(), instances.end());
    auto services = mdnspp::aggregate(records);
    std::erase_if(services, [&](const resolved_service &service) { return !scoped.contains(service.instance_name); });
    return services;
}

}

#endif
