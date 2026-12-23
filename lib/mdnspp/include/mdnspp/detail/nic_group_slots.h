#ifndef HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_SLOTS_H
#define HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_SLOTS_H

#include "mdnspp/detail/nic_family_union.h"
#include "mdnspp/detail/nic_group_family.h"
#include "mdnspp/detail/nic_slot_retirement.h"
#include "mdnspp/detail/nic_group_retirement.h"

#include "mdnspp/policy.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/network_interface.h"
#include "mdnspp/basic_service_server.h"
#include "mdnspp/basic_service_monitor.h"

#include <array>
#include <tuple>
#include <memory>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <type_traits>
#include <unordered_map>

namespace mdnspp::detail {

template <policy_like P, template <typename...> class... Peers>
class nic_group_slots
{
public:
    using instance_tuple = std::tuple<std::vector<std::unique_ptr<Peers<P>>>...>;
    using executor_type = typename P::executor_type;

private:
    struct nic_slot
    {
        network_interface nic;
        std::shared_ptr<bool> token;
        // Declared before families: the monitors' callbacks reference the unions, which must be destroyed last.
        nic_family_unions unions;
        std::array<instance_tuple, address_families.size()> families;
    };

    using slot_map = std::unordered_map<uint32_t, nic_slot>;

public:
    explicit nic_group_slots(executor_type ex)
        : m_retired()
        , m_retired_slots(ex)
        , m_slots()
    {
    }

    bool contains(uint32_t index) const
    {
        return m_slots.contains(index);
    }

    std::weak_ptr<bool> token(uint32_t index) const
    {
        const auto it = m_slots.find(index);
        return it == m_slots.end() ? std::weak_ptr<bool>{} : it->second.token;
    }

    void add(const network_interface &nic, address_family family, instance_tuple instances)
    {
        auto &slot = m_slots[nic.index];
        slot.nic = nic;
        slot.families[family_slot(family)] = std::move(instances);
    }

    template <typename Build>
    void populate(const network_interface &nic, Build &&build)
    {
        auto &slot = m_slots[nic.index];
        slot.nic = nic;
        slot.token = std::make_shared<bool>(true);
        bool built = false;
        try
        {
            built = build(slot.unions);
        }
        catch(...)
        {
            remove(nic.index);
            throw;
        }
        if(!built)
            remove(nic.index);
    }

    void remove(uint32_t index)
    {
        auto it = m_slots.find(index);
        if(it != m_slots.end())
            retire(m_slots.extract(it));
    }

    void retire_all()
    {
        while(!m_slots.empty())
            retire(m_slots.extract(m_slots.begin()));
    }

    template <typename Fn>
    void for_each_monitor(Fn &&fn)
    {
        visit_slots(m_slots, [&fn](const network_interface &, auto &inst)
        {
            fn(inst);
        });
    }

    template <typename Fn>
    void visit_monitors(Fn &&fn) const
    {
        visit_slots(m_slots, fn);
    }

private:
    retired_servers<P> m_retired;
    retired_slots<P, typename slot_map::node_type> m_retired_slots;
    slot_map m_slots;

    template <template <typename...> class PeerTemplate,
              template <typename...> class Head,
              template <typename...> class... Tail>
    static constexpr std::size_t peer_index_of_impl(std::size_t current)
    {
        if constexpr(std::is_same_v<PeerTemplate<P>, Head<P>>)
            return current;
        else if constexpr(sizeof...(Tail) == 0)
            return std::size_t(-1);
        else
            return peer_index_of_impl<PeerTemplate, Tail...>(current + 1);
    }

    template <template <typename...> class PeerTemplate>
    static constexpr std::size_t peer_index_of()
    {
        return peer_index_of_impl<PeerTemplate, Peers...>(0);
    }

    template <typename Slots, typename Fn>
    static void visit_slots(Slots &slots, Fn &&fn)
    {
        constexpr std::size_t idx = peer_index_of<basic_service_monitor>();
        if constexpr(idx != std::size_t(-1))
        {
            for(auto &[nic_idx, slot] : slots)
            {
                for(auto &instances : slot.families)
                {
                    for(auto &inst_ptr : std::get<idx>(instances))
                        fn(slot.nic, *inst_ptr);
                }
            }
        }
    }

    void retire(typename slot_map::node_type node)
    {
        nic_slot &slot = node.mapped();
        slot.token.reset();
        for(auto &events : slot.unions)
        {
            if(events)
                events->close();
        }
        stop_families(slot);
        m_retired_slots.retire(std::move(node));
    }

    void stop_families(nic_slot &slot)
    {
        for(auto &instances : slot.families)
            std::apply([this](auto &...peers) { (stop_peer_instances(peers), ...); }, instances);
    }

    template <typename PeerType>
    void stop_peer_instances(std::vector<std::unique_ptr<PeerType>> &vec)
    {
        for(auto &inst : vec)
        {
            if(!inst)
                continue;
            if constexpr(std::is_same_v<PeerType, basic_service_server<P>>)
                m_retired.retire(std::move(inst));
            else
                inst->stop();
        }
    }
};

}

#endif
