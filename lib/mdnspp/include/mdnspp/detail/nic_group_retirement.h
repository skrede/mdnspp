#ifndef HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_RETIREMENT_H
#define HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_RETIREMENT_H

#include "mdnspp/detail/compat.h"

#include "mdnspp/policy.h"
#include "mdnspp/basic_service_server.h"

#include <mutex>
#include <memory>
#include <vector>
#include <utility>
#include <iterator>
#include <algorithm>
#include <functional>

namespace mdnspp::detail {

template <policy_like P>
class retired_servers
{
    using server_ptr = std::unique_ptr<basic_service_server<P>>;

    struct finish_notice
    {
        std::weak_ptr<bool> guard;
        typename P::executor_type executor;
        retired_servers &owner;

        void operator()() const
        {
            // A server destroyed with the retirement finishes after the guard expired, when its executor may be gone.
            if(guard.expired())
                return;
            P::post(executor, [guard = guard, owner = std::ref(owner)]
            {
                if(guard.lock()) owner.get().prune();
            });
        }
    };

public:
    retired_servers()
        : m_alive(std::make_shared<bool>(true))
    {
    }

    retired_servers(const retired_servers &) = delete;
    retired_servers &operator=(const retired_servers &) = delete;
    retired_servers(retired_servers &&) = delete;
    retired_servers &operator=(retired_servers &&) = delete;

    ~retired_servers()
    {
        m_alive.reset();
    }

    // A stopped server lives until its teardown ran and sent its goodbye; its finish posts the prune that destroys
    // it, never under this lock because a policy's post may run the prune at once.
    void retire(server_ptr server)
    {
        server->stop();
        move_only_function<void()> notify = finish_notice{std::weak_ptr<bool>(m_alive), server->m_executor, *this};
        {
            std::lock_guard lock(m_mutex);
            m_servers.push_back(std::move(server));
            if(m_servers.back()->m_lifecycle.when_finished(notify))
                return;
        }
        notify();
    }

private:
    std::shared_ptr<bool> m_alive;
    std::mutex m_mutex;
    std::vector<server_ptr> m_servers;

    void prune()
    {
        std::vector<server_ptr> finished;
        std::lock_guard lock(m_mutex);
        auto live_end = std::partition(m_servers.begin(), m_servers.end(), [](const server_ptr &server)
        {
            return !server->m_lifecycle.finished();
        });
        std::move(live_end, m_servers.end(), std::back_inserter(finished));
        m_servers.erase(live_end, m_servers.end());
    }
};

}

#endif
