#ifndef HPP_GUARD_MDNSPP_DETAIL_BROWSE_INDEX_H
#define HPP_GUARD_MDNSPP_DETAIL_BROWSE_INDEX_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/span_lookup.h"
#include "mdnspp/detail/browse_scope.h"
#include "mdnspp/detail/origin_quota.h"
#include "mdnspp/detail/browse_pending.h"
#include "mdnspp/detail/follow_up_needs.h"
#include "mdnspp/detail/record_identity.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"

#include <map>
#include <set>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>

namespace mdnspp::detail {

// Library choice: a host's first changes of address presence re-plan the instances bound to it, later ones do not.
inline constexpr uint8_t browse_host_flip_limit = 4;

class browse_index
{
public:
    browse_index()
        : m_type()
        , m_lookup()
        , m_hosts()
        , m_flips()
        , m_quota(collected_record_capacity, collected_origin_share)
    {
    }

    void reset(dns_name type)
    {
        m_type = std::move(type);
        m_lookup = span_lookup();
        m_hosts.clear();
        m_flips.clear();
        m_quota.clear();
    }

    const span_lookup &lookup() const noexcept { return m_lookup; }

    bool in_scope(const dns_name &instance) const
    {
        return m_lookup.names(m_type, instance)
            || (typed_by(instance, m_type) && !m_lookup.tombstoned(instance) && m_lookup.has(instance, dns_type::srv));
    }

    // Names are admitted before services and services before addresses, so a record that depends on another of its
    // own packet finds it whatever their order on the wire.
    std::vector<mdns_record_variant> admit(std::vector<mdns_record_variant> batch, const std::string &origin,
                                           const question_counts &pending, std::set<dns_name> &touched)
    {
        std::vector<bool> taken(batch.size(), false);
        for(uint8_t stage = 0; stage < stage_count; ++stage)
        {
            for(std::size_t i = 0; i < batch.size() && m_quota.admits(origin); ++i)
            {
                if(stage_of(batch[i]) == stage && relevant(batch[i], pending))
                    taken[i] = take(batch[i], origin, touched);
            }
        }
        return in_batch_order(std::move(batch), taken);
    }

private:
    dns_name m_type;
    span_lookup m_lookup;
    std::map<dns_name, std::set<dns_name>> m_hosts;
    std::map<dns_name, uint32_t> m_flips;
    origin_quota m_quota;

    static constexpr uint8_t stage_count = 3;

    static uint8_t stage_of(const mdns_record_variant &rec)
    {
        auto type = extract_name_type(rec).type;
        if(type == dns_type::srv || type == dns_type::txt)
            return 1;
        return type == dns_type::a || type == dns_type::aaaa ? 2 : 0;
    }

    static std::vector<mdns_record_variant> in_batch_order(std::vector<mdns_record_variant> batch,
                                                           const std::vector<bool> &taken)
    {
        std::vector<mdns_record_variant> admitted;
        for(std::size_t i = 0; i < batch.size(); ++i)
        {
            if(taken[i])
                admitted.push_back(std::move(batch[i]));
        }
        return admitted;
    }

    bool owner_in_scope(const dns_name &owner) const
    {
        return typed_by(owner, m_type) || m_lookup.names(m_type, owner);
    }

    bool relevant(const mdns_record_variant &rec, const question_counts &pending) const
    {
        auto key = extract_name_type(rec);
        if(key.name == m_type || pending.contains(question_key{key.name, key.type}))
            return true;
        if(key.type == dns_type::srv || key.type == dns_type::txt)
            return owner_in_scope(key.name);
        return (key.type == dns_type::a || key.type == dns_type::aaaa) && m_hosts.contains(key.name);
    }

    bool addressed(const dns_name &host) const
    {
        return m_lookup.has(host, dns_type::a) || m_lookup.has(host, dns_type::aaaa);
    }

    bool take(const mdns_record_variant &rec, const std::string &origin, std::set<dns_name> &touched)
    {
        auto key = extract_name_type(rec);
        bool had_address = stage_of(rec) == 2 && addressed(key.name);
        if(!m_lookup.add(rec))
            return false;
        m_quota.take(origin);
        if(stage_of(rec) == 2)
            note_address(key.name, had_address, touched);
        else if(const auto *ptr = std::get_if<record_ptr>(&rec))
            touched.insert(ptr->ptr_name);
        else if(const auto *srv = std::get_if<record_srv>(&rec))
            note_target(*srv, touched);
        else if(key.type == dns_type::txt)
            touched.insert(key.name);
        return true;
    }

    void note_target(const record_srv &srv, std::set<dns_name> &touched)
    {
        touched.insert(srv.name);
        if(srv.ttl != 0 && owner_in_scope(srv.name))
            m_hosts[srv.srv_name].insert(srv.name);
    }

    void note_address(const dns_name &host, bool had_address, std::set<dns_name> &touched)
    {
        auto bound = m_hosts.find(host);
        if(bound != m_hosts.end() && had_address != addressed(host) && m_flips[host]++ < browse_host_flip_limit)
            touched.insert(bound->second.begin(), bound->second.end());
    }
};

}

#endif
