#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_TOUCHED_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_TOUCHED_H

#include "mdnspp/detail/monitor_lookup.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/monitor_options.h"

#include <map>
#include <vector>
#include <cstdint>
#include <variant>
#include <optional>
#include <type_traits>

namespace mdnspp::detail {

struct instance_touch
{
    dns_name instance;
    std::optional<loss_reason> ptr_loss{};
    std::optional<uint32_t> srv_refresh_ttl{};
    bool srv_expired{false};
    bool srv_goodbye{false};
    bool ptr_answered{false};
    bool ptr_goodbye{false};
    std::vector<dns_name> ptr_goodbye_owners{};
    std::vector<dns_name> ptr_lost_owners{};

    loss_reason loss() const { return ptr_loss.value_or(ptr_goodbye ? loss_reason::goodbye : loss_reason::timeout); }
};

class touched_instances
{
public:
    touched_instances()
        : m_items()
    {
    }

    instance_touch &touch(const dns_name &instance)
    {
        auto it = m_items.find(instance);
        if(it == m_items.end())
            it = m_items.emplace(instance, instance_touch{instance}).first;
        return it->second;
    }

    const std::map<dns_name, instance_touch> &items() const noexcept { return m_items; }

    bool empty() const noexcept { return m_items.empty(); }

private:
    std::map<dns_name, instance_touch> m_items;
};

// A released hold is reconciled as an SRV expiry, so an SRV still missing starts a reconfirm as its expiry would have.
inline touched_instances touch_released(const std::vector<dns_name> &instances)
{
    touched_instances touched;
    for(const auto &instance : instances)
        touched.touch(instance).srv_expired = true;
    return touched;
}

inline void touch_targeting(touched_instances &touched, const dns_name &host, const host_instances &index)
{
    if(auto it = index.find(host); it != index.end())
    {
        for(const auto &instance : it->second)
            touched.touch(instance);
    }
}

inline void touch_inserted_ptr(touched_instances &touched, const record_ptr &ptr)
{
    auto &touch = touched.touch(ptr.ptr_name);
    touch.ptr_answered |= ptr.ttl > 0;
    touch.ptr_goodbye |= ptr.ttl == 0;
    if(ptr.ttl == 0)
        touch.ptr_goodbye_owners.push_back(ptr.name);
}

inline void touch_inserted(touched_instances &touched, const mdns_record_variant &rec, const host_instances &index)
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
        else
            touch_targeting(touched, r.name, index);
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

inline void touch_expired(touched_instances &touched, const cache_entry &entry, const host_instances &index)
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
            touch_targeting(touched, r.name, index);
    }, entry.record);
}

inline touched_instances touch_expired_all(const std::vector<cache_entry> &expired, const host_instances &index)
{
    touched_instances touched;
    for(const auto &entry : expired)
        touch_expired(touched, entry, index);
    return touched;
}

}

#endif
