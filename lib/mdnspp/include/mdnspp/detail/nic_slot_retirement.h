#ifndef HPP_GUARD_MDNSPP_DETAIL_NIC_SLOT_RETIREMENT_H
#define HPP_GUARD_MDNSPP_DETAIL_NIC_SLOT_RETIREMENT_H

#include "mdnspp/policy.h"

#include <mutex>
#include <memory>
#include <vector>
#include <utility>

namespace mdnspp::detail {

// A group may be stopped from a callback of one of its own peers, so a stopped slot lives until a posted task runs,
// after that callback has returned.
template <policy_like P, typename Node>
class retired_slots
{
public:
    using executor_type = typename P::executor_type;

    explicit retired_slots(executor_type ex)
        : m_alive(std::make_shared<bool>(true))
        , m_mutex()
        , m_nodes()
        , m_executor(ex)
    {
    }

    retired_slots(const retired_slots &) = delete;
    retired_slots &operator=(const retired_slots &) = delete;
    retired_slots(retired_slots &&) = delete;
    retired_slots &operator=(retired_slots &&) = delete;

    ~retired_slots()
    {
        m_alive.reset();
    }

    void retire(Node node)
    {
        {
            std::lock_guard lock(m_mutex);
            m_nodes.push_back(std::move(node));
        }
        P::post(m_executor, [this, guard = std::weak_ptr<bool>(m_alive)]
        {
            if(!guard.expired())
                prune();
        });
    }

private:
    std::shared_ptr<bool> m_alive;
    std::mutex m_mutex;
    std::vector<Node> m_nodes;
    executor_type m_executor;

    void prune()
    {
        std::vector<Node> finished;
        std::lock_guard lock(m_mutex);
        finished.swap(m_nodes);
    }
};

}

#endif
