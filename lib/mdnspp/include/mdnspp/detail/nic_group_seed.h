#ifndef HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_SEED_H
#define HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_SEED_H

#include "mdnspp/detail/nic_group_slots.h"
#include "mdnspp/detail/nic_group_start.h"
#include "mdnspp/detail/nic_family_union.h"
#include "mdnspp/detail/nic_group_family.h"
#include "mdnspp/detail/nic_group_builder.h"
#include "mdnspp/detail/nic_group_watches.h"
#include "mdnspp/detail/interface_addresses.h"

#include "mdnspp/policy.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/network_interface.h"
#include "mdnspp/nic_group_options.h"

#include <utility>
#include <system_error>

namespace mdnspp::detail {

template <policy_like P, template <typename...> class... Peers>
class nic_group_seed
{
public:
    nic_group_seed(basic_nic_group_options<P> &grp_opts, nic_group_builder<P, Peers...> &builder,
                   nic_group_slots<P, Peers...> &slots, const nic_group_watches &watches,
                   nic_group_faults<P, Peers...> &faults)
        : m_grp_opts(grp_opts)
        , m_builder(builder)
        , m_slots(slots)
        , m_watches(watches)
        , m_faults(faults)
    {
    }

    void add(const network_interface &nic)
    {
        if(m_slots.contains(nic.index))
            return;
        if(m_grp_opts.interface_filter && !m_grp_opts.interface_filter(nic))
            return;

        m_slots.populate(nic, [&](nic_family_unions &unions)
        {
            const member_fault fault = m_faults.handler_for(nic, m_slots.token(nic.index));
            bool built = false;
            for(address_family family : address_families)
            {
                if(has_family(nic, family))
                    built = add_family(nic, family, unions, fault) || built;
            }
            return built;
        });
    }

private:
    basic_nic_group_options<P> &m_grp_opts;
    nic_group_builder<P, Peers...> &m_builder;
    nic_group_slots<P, Peers...> &m_slots;
    const nic_group_watches &m_watches;
    nic_group_faults<P, Peers...> &m_faults;

    bool add_family(const network_interface &nic, address_family family, nic_family_unions &unions,
                    const member_fault &fault)
    {
        const auto sock_opts = socket_options_for(nic, family);
        if(!family_matches(sock_opts, family))
        {
            if(m_grp_opts.on_error)
                m_grp_opts.on_error(nic, std::make_error_code(std::errc::invalid_argument), "socket_options_factory");
            return false;
        }
        typename nic_group_slots<P, Peers...>::instance_tuple instances;
        if(!m_builder.build(instances, {nic, family, sock_opts, unions, fault}, m_watches.names()))
            return false;
        m_slots.add(nic, family, std::move(instances));
        return true;
    }

    policy_socket_options_t<P> socket_options_for(const network_interface &nic, address_family family)
    {
        if(m_grp_opts.socket_options_factory)
            return m_grp_opts.socket_options_factory(nic, family);
        return default_family_options<policy_socket_options_t<P>>(nic, family);
    }
};

}

#endif
