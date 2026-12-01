#ifndef HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_TARGETS_H
#define HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_TARGETS_H

#include "mdnspp/detail/record_identity.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"

#include <vector>
#include <cstddef>
#include <variant>
#include <optional>
#include <type_traits>
#include <unordered_map>

namespace mdnspp::detail {

class record_target_index
{
    struct link
    {
        record_name_type key;
        dns_name owner;
    };

    using owner_counts = std::unordered_map<dns_name, std::size_t>;

public:
    record_target_index()
        : m_targets()
        , m_size(0)
    {
    }

    void note_added(const mdns_record_variant &rec)
    {
        if (auto found = link_of(rec))
        {
            ++m_targets[found->key][found->owner];
            ++m_size;
        }
    }

    void note_removed(const mdns_record_variant &rec)
    {
        auto found = link_of(rec);
        if (!found)
            return;
        auto &counts = m_targets[found->key];
        if (--counts[found->owner] == 0 && counts.erase(found->owner) && counts.empty())
            m_targets.erase(found->key);
        --m_size;
    }

    std::vector<dns_name> owners(const dns_name &target, dns_type type, dns_class rclass = dns_class::in) const
    {
        std::vector<dns_name> result;
        auto targeted = m_targets.find(record_name_type{target, type, rclass});
        if (targeted != m_targets.end())
            for (const auto &[owner, count] : targeted->second)
                result.push_back(owner);
        return result;
    }

    std::size_t size() const noexcept
    {
        return m_size;
    }

private:
    std::unordered_map<record_name_type, owner_counts, record_name_type_hash> m_targets;
    std::size_t m_size;

    static std::optional<link> link_of(const mdns_record_variant &rec)
    {
        return std::visit([](const auto &r) -> std::optional<link> {
            using record_t = std::remove_cvref_t<decltype(r)>;
            if constexpr (std::is_same_v<record_t, record_ptr>)
                return link{record_name_type{r.ptr_name, record_t::rtype, r.rclass}, r.name};
            else if constexpr (std::is_same_v<record_t, record_srv>)
                return link{record_name_type{r.srv_name, record_t::rtype, r.rclass}, r.name};
            else
                return std::nullopt;
        }, rec);
    }
};

}

#endif
