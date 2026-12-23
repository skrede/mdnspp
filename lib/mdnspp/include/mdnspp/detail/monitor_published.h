#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_PUBLISHED_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_PUBLISHED_H

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/resolved_service.h"

#include <map>
#include <vector>
#include <cstddef>
#include <utility>
#include <variant>
#include <optional>

namespace mdnspp::detail {

struct published_instance
{
    dns_name service_type;
    resolved_service last_known;
    bool visible;
    dns_name target;

    published_instance()
        : service_type()
        , last_known()
        , visible(false)
        , target()
    {
    }

    published_instance(dns_name type, resolved_service service, bool is_visible, dns_name host)
        : service_type(std::move(type))
        , last_known(std::move(service))
        , visible(is_visible)
        , target(std::move(host))
    {
    }
};

inline bool same_listed_state(const resolved_service &a, const resolved_service &b)
{
    return a.instance_name == b.instance_name && a.hostname == b.hostname && a.port == b.port &&
           a.priority == b.priority && a.weight == b.weight && a.wire_ttl == b.wire_ttl &&
           a.txt_entries == b.txt_entries && a.ipv4_addresses == b.ipv4_addresses &&
           a.ipv6_addresses == b.ipv6_addresses;
}

class monitor_published
{
public:
    monitor_published()
        : m_instances()
        , m_hosts()
        , m_changed(false)
    {
    }

    const published_instance *find(const dns_name &instance) const
    {
        auto it = m_instances.find(instance);
        return it == m_instances.end() ? nullptr : &it->second;
    }

    void publish(const dns_name &instance, published_instance entry)
    {
        if(const auto *previous = find(instance))
            release_host(previous->target);
        acquire_host(entry.target);
        m_instances.insert_or_assign(instance, std::move(entry));
        m_changed = true;
    }

    void show(const dns_name &instance, resolved_service service)
    {
        auto it = m_instances.find(instance);
        if(it == m_instances.end())
            return;
        const bool changed = !it->second.visible || !same_listed_state(it->second.last_known, service);
        move_target(it->second, service.hostname);
        it->second.last_known = std::move(service);
        it->second.visible = true;
        m_changed = m_changed || changed;
    }

    void retype(const dns_name &instance, const dns_name &type)
    {
        if(auto it = m_instances.find(instance); it != m_instances.end())
            it->second.service_type = type;
    }

    // The listed state stays as the loss payload; only the pinned target follows the anchor SRV.
    void hide(const dns_name &instance, const dns_name &target)
    {
        auto it = m_instances.find(instance);
        if(it == m_instances.end())
            return;
        const bool changed = it->second.visible || it->second.target != target;
        move_target(it->second, target);
        it->second.visible = false;
        m_changed = m_changed || changed;
    }

    std::optional<published_instance> erase(const dns_name &instance)
    {
        auto it = m_instances.find(instance);
        if(it == m_instances.end())
            return std::nullopt;
        release_host(it->second.target);
        std::optional<published_instance> erased{std::move(it->second)};
        m_instances.erase(it);
        m_changed = true;
        return erased;
    }

    bool take_changed() noexcept { return std::exchange(m_changed, false); }

    const std::map<dns_name, published_instance> &entries() const noexcept { return m_instances; }

    std::size_t size() const noexcept { return m_instances.size(); }

    std::vector<dns_name> instances_of(const dns_name &type) const
    {
        std::vector<dns_name> instances;
        for(const auto &[instance, entry] : m_instances)
        {
            if(entry.service_type == type)
                instances.push_back(instance);
        }
        return instances;
    }

    std::vector<resolved_service> visible_services() const
    {
        std::vector<resolved_service> services;
        for(const auto &[instance, entry] : m_instances)
        {
            if(entry.visible)
                services.push_back(entry.last_known);
        }
        return services;
    }

    bool references(const mdns_record_variant &record) const
    {
        return std::visit([this](const auto &r) { return references_record(r); }, record);
    }

private:
    std::map<dns_name, published_instance> m_instances;
    std::map<dns_name, std::size_t> m_hosts;
    bool m_changed;

    void acquire_host(const dns_name &host)
    {
        if(!host.empty())
            ++m_hosts[host];
    }

    void move_target(published_instance &entry, const dns_name &target)
    {
        release_host(entry.target);
        acquire_host(target);
        entry.target = target;
    }

    void release_host(const dns_name &host)
    {
        if(auto it = m_hosts.find(host); it != m_hosts.end() && --it->second == 0)
            m_hosts.erase(it);
    }

    bool references_record(const record_ptr &r) const
    {
        const auto *entry = find(r.ptr_name);
        return entry && entry->service_type == r.name;
    }

    bool references_record(const record_srv &r) const { return find(r.name) != nullptr; }

    bool references_record(const record_txt &r) const { return find(r.name) != nullptr; }

    bool references_record(const record_a &r) const { return m_hosts.contains(r.name); }

    bool references_record(const record_aaaa &r) const { return m_hosts.contains(r.name); }

    template <typename Other>
    bool references_record(const Other &) const
    {
        return false;
    }
};

}

#endif
