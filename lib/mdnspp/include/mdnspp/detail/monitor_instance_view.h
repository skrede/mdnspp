#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_INSTANCE_VIEW_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_INSTANCE_VIEW_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/host_addresses.h"
#include "mdnspp/detail/monitor_lookup.h"
#include "mdnspp/detail/monitor_touched.h"
#include "mdnspp/detail/monitor_interest.h"
#include "mdnspp/detail/monitor_published.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/monitor_options.h"

#include <optional>

namespace mdnspp::detail {

template <typename Clock>
class monitor_instance_view
{
public:
    monitor_instance_view(const monitor_lookup<Clock> &lookup, const monitor_published &published,
                          const monitor_interest &interest)
        : m_lookup(lookup)
        , m_published(published)
        , m_interest(interest)
    {
    }

    std::optional<dns_name> type_for(const dns_name &instance) const
    {
        if(const auto *entry = m_published.find(instance))
            return entry->service_type;
        if(auto type = m_lookup.type_of(instance))
            return type;
        if(const auto *entry = m_interest.find(instance))
            return entry->type;
        return std::nullopt;
    }

    derived_instance derive(const dns_name &type, const dns_name &instance, host_address_memo &memo) const
    {
        auto find = [this](const dns_name &name, dns_type rtype) { return m_lookup.records(name, rtype); };
        auto derived = resolve_instance(instance, find, [&](const dns_name &host) -> const address_lists & {
            return memo.of(host, find);
        });
        derived.ptr_present = m_lookup.names(type, instance);
        return derived;
    }

    bool visible(const dns_name &instance) const
    {
        const auto *shown = m_published.find(instance);
        return shown && shown->visible;
    }

    // Until a PTR names an interest instance, its SRV stands in for the PTR; afterwards only the PTR anchors it.
    bool interest_only(const dns_name &instance) const
    {
        const auto *entry = m_interest.find(instance);
        return entry && !entry->ptr_named;
    }

    bool anchored(const dns_name &instance, const derived_instance &derived) const
    {
        return derived.ptr_present || (derived.service && interest_only(instance));
    }

    bool tracked(const dns_name &instance, const derived_instance &derived) const
    {
        return derived.ptr_present || m_interest.find(instance) != nullptr;
    }

    loss_reason loss_of(const instance_touch &touch) const
    {
        if(!interest_only(touch.instance))
            return touch.loss();
        return touch.srv_goodbye ? loss_reason::goodbye : loss_reason::timeout;
    }

private:
    const monitor_lookup<Clock> &m_lookup;
    const monitor_published &m_published;
    const monitor_interest &m_interest;
};

}

#endif
