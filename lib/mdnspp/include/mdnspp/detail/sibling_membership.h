#ifndef HPP_GUARD_MDNSPP_DETAIL_SIBLING_MEMBERSHIP_H
#define HPP_GUARD_MDNSPP_DETAIL_SIBLING_MEMBERSHIP_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/sibling_records.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/service_info.h"

#include <memory>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <optional>

namespace mdnspp::detail {

class sibling_membership
{
public:
    sibling_membership(std::shared_ptr<sibling_records> registry, std::size_t element)
        : m_registry(std::move(registry))
        , m_id(m_registry ? m_registry->join(element) : 0)
    {
    }

    sibling_membership(const sibling_membership &) = delete;
    sibling_membership &operator=(const sibling_membership &) = delete;
    sibling_membership(sibling_membership &&) = delete;
    sibling_membership &operator=(sibling_membership &&) = delete;

    ~sibling_membership()
    {
        withdraw();
    }

    void publish(const service_info &info)
    {
        if(m_registry)
            m_registry->publish(m_id, info);
    }

    void withdraw()
    {
        if(m_registry)
            m_registry->leave(m_id);
    }

    bool owns(const mdns_record_variant &record) const
    {
        return m_registry && m_registry->owns(m_id, record);
    }

    bool in_group() const noexcept
    {
        return m_registry != nullptr;
    }

    void set_handler(sibling_rename_handler handler)
    {
        if(m_registry)
            m_registry->set_handler(m_id, std::move(handler));
    }

    std::optional<dns_name> adopted(conflict_owner owner, const dns_name &old) const
    {
        if(!m_registry)
            return std::nullopt;
        return m_registry->adopted(m_id, owner, old);
    }

    dns_name settle_rename(conflict_owner owner, const dns_name &old, dns_name proposed)
    {
        if(!m_registry)
            return proposed;
        return m_registry->settle_rename(m_id, owner, old, std::move(proposed));
    }

    void apply_renames(service_info &info) const
    {
        if(m_registry)
            m_registry->apply_renames(m_id, info);
    }

private:
    std::shared_ptr<sibling_records> m_registry;
    uint64_t m_id;
};

}

#endif
