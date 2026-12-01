#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_TOUCHED_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_TOUCHED_H

#include "mdnspp/detail/service_view.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/monitor_options.h"

#include <map>
#include <vector>
#include <cstdint>
#include <utility>
#include <variant>
#include <optional>
#include <type_traits>

namespace mdnspp::detail {

struct instance_touch
{
    explicit instance_touch(dns_name name)
        : instance(std::move(name))
        , ptr_loss()
        , srv_refresh_ttl()
        , srv_expired(false)
        , srv_goodbye(false)
        , ptr_answered(false)
        , ptr_goodbye(false)
        , ptr_goodbye_owners()
        , ptr_lost_owners()
    {
    }

    dns_name instance;
    std::optional<loss_reason> ptr_loss;
    std::optional<uint32_t> srv_refresh_ttl;
    bool srv_expired;
    bool srv_goodbye;
    bool ptr_answered;
    bool ptr_goodbye;
    std::vector<dns_name> ptr_goodbye_owners;
    std::vector<dns_name> ptr_lost_owners;

    loss_reason loss() const { return ptr_loss.value_or(ptr_goodbye ? loss_reason::goodbye : loss_reason::timeout); }
};

class touched_instances
{
public:
    touched_instances()
        : m_items()
        , m_hosts()
    {
    }

    instance_touch &touch(const dns_name &instance)
    {
        auto it = m_items.find(instance);
        if(it == m_items.end())
            it = m_items.emplace(instance, instance_touch(instance)).first;
        return it->second;
    }

    void note_host(const dns_name &host, address_lists lists) { m_hosts.insert_or_assign(host, std::move(lists)); }

    const std::map<dns_name, instance_touch> &items() const noexcept { return m_items; }

    const std::map<dns_name, address_lists> &hosts() const noexcept { return m_hosts; }

    bool empty() const noexcept { return m_items.empty(); }

private:
    std::map<dns_name, instance_touch> m_items;
    std::map<dns_name, address_lists> m_hosts;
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
void touch_targeting(touched_instances &touched, const dns_name &host, const Lookup &lookup)
{
    for(const auto &instance : lookup.instances_targeting(host))
        touched.touch(instance);
}

inline void touch_inserted_ptr(touched_instances &touched, const record_ptr &ptr)
{
    auto &touch = touched.touch(ptr.ptr_name);
    touch.ptr_answered |= ptr.ttl > 0;
    touch.ptr_goodbye |= ptr.ttl == 0;
    if(ptr.ttl == 0)
        touch.ptr_goodbye_owners.push_back(ptr.name);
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

inline void touch_lost_ptr(touched_instances &touched, const record_ptr &ptr, bool goodbye)
{
    auto &touch = touched.touch(ptr.ptr_name);
    touch.ptr_lost_owners.push_back(ptr.name);
    bool already_goodbye = touch.ptr_loss == loss_reason::goodbye;
    touch.ptr_loss = (goodbye || already_goodbye) ? loss_reason::goodbye : loss_reason::timeout;
}

inline void touch_lost_srv(touched_instances &touched, const record_srv &srv, bool goodbye)
{
    auto &touch = touched.touch(srv.name);
    touch.srv_expired = true;
    touch.srv_goodbye |= goodbye;
}

template <typename Lookup>
void touch_expired(touched_instances &touched, const cache_entry &entry, const Lookup &lookup)
{
    std::visit([&](const auto &r) {
        using record = std::remove_cvref_t<decltype(r)>;
        if constexpr(std::is_same_v<record, record_ptr>)
            touch_lost_ptr(touched, r, entry.goodbye);
        else if constexpr(std::is_same_v<record, record_srv>)
            touch_lost_srv(touched, r, entry.goodbye);
        else if constexpr(std::is_same_v<record, record_txt>)
            touched.touch(r.name);
        else
            touch_targeting(touched, r.name, lookup);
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
