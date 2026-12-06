#ifndef HPP_GUARD_MDNSPP_DETAIL_SIBLING_RECORDS_H
#define HPP_GUARD_MDNSPP_DETAIL_SIBLING_RECORDS_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/owner_name.h"
#include "mdnspp/detail/sibling_renames.h"
#include "mdnspp/detail/server_record_match.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/service_info.h"

#include <map>
#include <mutex>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>
#include <optional>

namespace mdnspp::detail {

using sibling_rename_handler = move_only_function<void(conflict_owner, const dns_name &, const dns_name &)>;

// RFC 6762 section 14: the per-NIC servers of one group may hear each other on one link, so a record another
// member publishes is not a conflict. Address records belong to the whole group (one host); SRV and TXT records
// only to members built from the same options element, so two elements claiming one instance name still conflict.
class sibling_records
{
    struct member
    {
        std::size_t element;
        std::optional<service_info> info;
        sibling_rename_handler handler;
    };

public:
    sibling_records()
        : m_next_id(0)
        , m_mutex()
        , m_members()
        , m_renames()
    {
    }

    uint64_t join(std::size_t element)
    {
        std::lock_guard lock(m_mutex);
        m_members.emplace(m_next_id, member{element, std::nullopt, sibling_rename_handler{}});
        return m_next_id++;
    }

    void publish(uint64_t id, service_info info)
    {
        std::lock_guard lock(m_mutex);
        if(auto it = m_members.find(id); it != m_members.end())
            it->second.info = std::move(info);
        sweep_renames();
    }

    void leave(uint64_t id)
    {
        std::lock_guard lock(m_mutex);
        m_members.erase(id);
        sweep_renames();
    }

    bool owns(uint64_t id, const mdns_record_variant &record) const
    {
        std::lock_guard lock(m_mutex);
        auto self = m_members.find(id);
        if(self == m_members.end())
            return false;
        bool group_wide = std::holds_alternative<record_a>(record) || std::holds_alternative<record_aaaa>(record);
        for(const auto &[other, m] : m_members)
        {
            if(other == id || !m.info.has_value())
                continue;
            if((group_wide || m.element == self->second.element) && record_matches_ours(record, *m.info))
                return true;
        }
        return false;
    }

    void set_handler(uint64_t id, sibling_rename_handler handler)
    {
        std::lock_guard lock(m_mutex);
        if(auto it = m_members.find(id); it != m_members.end())
            it->second.handler = std::move(handler);
    }

    std::optional<dns_name> adopted(uint64_t id, conflict_owner owner, const dns_name &old) const
    {
        std::lock_guard lock(m_mutex);
        auto self = m_members.find(id);
        if(self == m_members.end())
            return std::nullopt;
        return m_renames.lookup(self->second.element, owner, old);
    }

    // The handlers only post work to their own server, so running them under the lock calls no user code.
    dns_name settle_rename(uint64_t id, conflict_owner owner, const dns_name &old, dns_name proposed)
    {
        if(proposed == old)
            return proposed;
        std::lock_guard lock(m_mutex);
        auto self = m_members.find(id);
        if(self == m_members.end())
            return proposed;
        dns_name settled = m_renames.settle(self->second.element, owner, old, std::move(proposed),
                                            holders(self->second.element, owner, old));
        for(auto &[other, m] : m_members)
        {
            if(other != id && m.handler && holds_name(m, self->second.element, owner, old))
                m.handler(owner, old, settled);
        }
        return settled;
    }

    void apply_renames(uint64_t id, service_info &info) const
    {
        std::lock_guard lock(m_mutex);
        if(auto self = m_members.find(id); self != m_members.end())
            m_renames.apply(self->second.element, info);
    }

private:
    uint64_t m_next_id;
    mutable std::mutex m_mutex;
    std::map<uint64_t, member> m_members;
    sibling_renames m_renames;

    void sweep_renames()
    {
        m_renames.sweep([this](std::size_t scope, conflict_owner owner, const dns_name &name)
        {
            return holders(scope, owner, name);
        });
    }

    std::vector<uint64_t> holders(std::size_t scope, conflict_owner owner, const dns_name &name) const
    {
        std::vector<uint64_t> ids;
        for(const auto &[id, m] : m_members)
        {
            if(holds_name(m, scope, owner, name))
                ids.push_back(id);
        }
        return ids;
    }

    static bool holds_name(const member &m, std::size_t element, conflict_owner owner, const dns_name &old)
    {
        if(!m.info.has_value() || owner_name(*m.info, owner) != old)
            return false;
        return owner == conflict_owner::hostname ? owns_host(*m.info) : m.element == element;
    }
};

}

#endif
