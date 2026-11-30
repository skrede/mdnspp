#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_TOUCHED_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_TOUCHED_H

#include "mdnspp/detail/monitor_lookup.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/monitor_options.h"

#include <vector>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <optional>
#include <type_traits>
#include <unordered_map>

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

    loss_reason loss() const { return ptr_loss.value_or(ptr_goodbye ? loss_reason::goodbye : loss_reason::timeout); }
};

class touched_instances
{
public:
    touched_instances()
        : m_items()
        , m_index()
    {
    }

    instance_touch &touch(const dns_name &instance)
    {
        auto [it, inserted] = m_index.try_emplace(instance, m_items.size());
        if(inserted)
            m_items.push_back(instance_touch{instance});
        return m_items[it->second];
    }

    const std::vector<instance_touch> &items() const noexcept { return m_items; }

    bool empty() const noexcept { return m_items.empty(); }

private:
    std::vector<instance_touch> m_items;
    std::unordered_map<dns_name, std::size_t> m_index;
};

// A released hold is reconciled as an SRV expiry, so an SRV still missing starts a reconfirm as its expiry would have.
inline touched_instances touch_released(const std::vector<dns_name> &instances)
{
    touched_instances touched;
    for(const auto &instance : instances)
        touched.touch(instance).srv_expired = true;
    return touched;
}

template <typename Clock>
void touch_targeting(touched_instances &touched, const dns_name &host, const monitor_lookup<Clock> &lookup)
{
    for(const auto &instance : lookup.instances_targeting(host))
        touched.touch(instance);
}

inline void touch_inserted_ptr(touched_instances &touched, const record_ptr &ptr)
{
    auto &touch = touched.touch(ptr.ptr_name);
    touch.ptr_answered |= ptr.ttl > 0;
    touch.ptr_goodbye |= ptr.ttl == 0;
}

template <typename Clock>
void touch_inserted(touched_instances &touched, const mdns_record_variant &rec, const monitor_lookup<Clock> &lookup)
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
            touch_targeting(touched, r.name, lookup);
    }, rec);
}

inline void touch_lost_ptr(touched_instances &touched, const record_ptr &ptr, bool goodbye)
{
    auto &touch = touched.touch(ptr.ptr_name);
    bool already_goodbye = touch.ptr_loss == loss_reason::goodbye;
    touch.ptr_loss = (goodbye || already_goodbye) ? loss_reason::goodbye : loss_reason::timeout;
}

inline void touch_lost_srv(touched_instances &touched, const record_srv &srv, bool goodbye)
{
    auto &touch = touched.touch(srv.name);
    touch.srv_expired = true;
    touch.srv_goodbye |= goodbye;
}

template <typename Clock>
void touch_expired(touched_instances &touched, const cache_entry &entry, const monitor_lookup<Clock> &lookup)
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

template <typename Clock>
touched_instances touch_expired_all(const std::vector<cache_entry> &expired, const monitor_lookup<Clock> &lookup)
{
    touched_instances touched;
    for(const auto &entry : expired)
        touch_expired(touched, entry, lookup);
    return touched;
}

}

#endif
