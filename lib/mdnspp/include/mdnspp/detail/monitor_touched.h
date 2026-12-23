#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_TOUCHED_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_TOUCHED_H

#include "mdnspp/detail/service_view.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/monitor_options.h"

#include <map>
#include <string>
#include <vector>
#include <cstdint>
#include <utility>
#include <variant>
#include <optional>
#include <algorithm>
#include <type_traits>

namespace mdnspp::detail {

struct instance_touch
{
    instance_touch(dns_name name, std::string source)
        : instance(std::move(name))
        , origin(std::move(source))
        , ptr_loss()
        , srv_refresh_ttl()
        , srv_expired(false)
        , srv_goodbye(false)
        , ptr_answered(false)
        , ptr_goodbye(false)
        , ptr_goodbye_owners()
        , ptr_lost_owners()
        , ptr_ttls()
    {
    }

    dns_name instance;
    std::string origin;
    std::optional<loss_reason> ptr_loss;
    std::optional<uint32_t> srv_refresh_ttl;
    bool srv_expired;
    bool srv_goodbye;
    bool ptr_answered;
    bool ptr_goodbye;
    std::vector<dns_name> ptr_goodbye_owners;
    std::vector<dns_name> ptr_lost_owners;
    std::map<dns_name, uint32_t> ptr_ttls;

    bool ptr_withdrawn_by(const dns_name &owner) const
    {
        return std::ranges::find(ptr_goodbye_owners, owner) != ptr_goodbye_owners.end();
    }

    bool ptr_timed_out_under(const dns_name &owner) const
    {
        return ptr_loss == loss_reason::timeout
            && std::ranges::find(ptr_lost_owners, owner) != ptr_lost_owners.end();
    }

    loss_reason loss() const { return ptr_loss.value_or(ptr_goodbye ? loss_reason::goodbye : loss_reason::timeout); }
};

class touched_instances
{
public:
    explicit touched_instances(std::string origin = std::string())
        : m_items()
        , m_hosts()
        , m_origin(std::move(origin))
    {
    }

    instance_touch &touch(const dns_name &instance) { return touch(instance, m_origin); }

    instance_touch &touch(const dns_name &instance, const std::string &origin)
    {
        auto it = m_items.find(instance);
        if(it == m_items.end())
            it = m_items.emplace(instance, instance_touch(instance, origin)).first;
        return it->second;
    }

    const std::string &origin() const noexcept { return m_origin; }

    void note_host(const dns_name &host, address_lists lists) { m_hosts.insert_or_assign(host, std::move(lists)); }

    const std::map<dns_name, instance_touch> &items() const noexcept { return m_items; }

    const std::map<dns_name, address_lists> &hosts() const noexcept { return m_hosts; }

    bool empty() const noexcept { return m_items.empty(); }

private:
    std::map<dns_name, instance_touch> m_items;
    std::map<dns_name, address_lists> m_hosts;
    std::string m_origin;
};

// A released hold is reconciled as an SRV expiry, so an SRV still missing starts a reconfirm as its expiry would have.
inline touched_instances touch_released(const std::vector<dns_name> &instances)
{
    touched_instances touched;
    for(const auto &instance : instances)
        touched.touch(instance).srv_expired = true;
    return touched;
}

template <typename Lookup>
void touch_targeting(touched_instances &touched, const dns_name &host, const Lookup &lookup, const std::string &origin)
{
    for(const auto &instance : lookup.instances_targeting(host))
        touched.touch(instance, origin);
}

inline void touch_inserted_ptr(touched_instances &touched, const record_ptr &ptr)
{
    auto &touch = touched.touch(ptr.ptr_name);
    touch.ptr_answered |= ptr.ttl > 0;
    touch.ptr_goodbye |= ptr.ttl == 0;
    if(ptr.ttl == 0)
        touch.ptr_goodbye_owners.push_back(ptr.name);
    else
        touch.ptr_ttls.insert_or_assign(ptr.name, ptr.ttl);
}

inline void touch_inserted(touched_instances &touched, const mdns_record_variant &rec)
{
    std::visit([&](const auto &r) {
        using record = std::remove_cvref_t<decltype(r)>;
        if constexpr(std::is_same_v<record, record_ptr>)
            touch_inserted_ptr(touched, r);
        else if constexpr(std::is_same_v<record, record_srv>)
        {
            auto &touch = touched.touch(r.name);
            if(r.ttl > 0)
                touch.srv_refresh_ttl = r.ttl;
        }
        else if constexpr(std::is_same_v<record, record_txt>)
            touched.touch(r.name);
    }, rec);
}

inline void touch_lost_ptr(touched_instances &touched, const record_ptr &ptr, const cache_entry &entry)
{
    auto &touch = touched.touch(ptr.ptr_name, entry.origin.address);
    touch.ptr_lost_owners.push_back(ptr.name);
    bool already_goodbye = touch.ptr_loss == loss_reason::goodbye;
    touch.ptr_loss = (entry.goodbye || already_goodbye) ? loss_reason::goodbye : loss_reason::timeout;
}

inline void touch_lost_srv(touched_instances &touched, const record_srv &srv, const cache_entry &entry)
{
    auto &touch = touched.touch(srv.name, entry.origin.address);
    touch.srv_expired = true;
    touch.srv_goodbye |= entry.goodbye;
}

template <typename Lookup>
void touch_expired(touched_instances &touched, const cache_entry &entry, const Lookup &lookup)
{
    std::visit([&](const auto &r) {
        using record = std::remove_cvref_t<decltype(r)>;
        if constexpr(std::is_same_v<record, record_ptr>)
            touch_lost_ptr(touched, r, entry);
        else if constexpr(std::is_same_v<record, record_srv>)
            touch_lost_srv(touched, r, entry);
        else if constexpr(std::is_same_v<record, record_txt>)
            touched.touch(r.name, entry.origin.address);
        else
            touch_targeting(touched, r.name, lookup, entry.origin.address);
    }, entry.record);
}

template <typename Lookup>
touched_instances touch_expired_all(const std::vector<cache_entry> &expired, const Lookup &lookup)
{
    touched_instances touched;
    for(const auto &entry : expired)
        touch_expired(touched, entry, lookup);
    return touched;
}

}

#endif
