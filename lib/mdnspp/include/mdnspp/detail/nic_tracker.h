#ifndef HPP_GUARD_MDNSPP_DETAIL_NIC_TRACKER_H
#define HPP_GUARD_MDNSPP_DETAIL_NIC_TRACKER_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/nic_diff.h"
#include "mdnspp/detail/locked_snapshot.h"

#include "mdnspp/network_interface.h"

#include <vector>
#include <utility>
#include <functional>
#include <system_error>

namespace mdnspp::detail {

using nic_enumerator = move_only_function<std::vector<network_interface>(std::error_code &)>;

class nic_tracker
{
public:
    explicit nic_tracker(nic_enumerator &enumerator)
        : m_enumerator(enumerator)
        , m_snapshot()
    {
        std::error_code ec;
        auto initial = enumerate(ec);
        if(ec)
            initial.clear();
        m_snapshot.publish(std::move(initial));
    }

    std::vector<nic_change> refresh()
    {
        std::error_code ec;
        auto interfaces = enumerate(ec);
        if(ec)
            return {};
        return update(std::move(interfaces));
    }

    std::vector<nic_change> update(std::vector<network_interface> next)
    {
        std::vector<nic_change> changes;
        if(auto previous = m_snapshot.get())
            changes = diff_nics(*previous, next);
        m_snapshot.publish(std::move(next));
        return changes;
    }

    std::vector<network_interface> current() const
    {
        return m_snapshot.copy();
    }

private:
    std::reference_wrapper<nic_enumerator> m_enumerator;
    locked_snapshot<network_interface> m_snapshot;

    std::vector<network_interface> enumerate(std::error_code &ec)
    {
        if(m_enumerator.get())
            return m_enumerator.get()(ec);
        return enumerate_interfaces(ec);
    }
};

}

#endif
