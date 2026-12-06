#ifndef HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_RETIREMENT_H
#define HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_RETIREMENT_H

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

    ~retired_servers()
    {
        m_alive.reset();
    }

    // A stopped server lives until its teardown ran and sent its goodbye; its finish posts the prune that destroys
    // it.
    void retire(server_ptr server)
    {
        server->stop();
        std::lock_guard lock(m_mutex);
        m_servers.push_back(std::move(server));
        basic_service_server<P> &retired = *m_servers.back();
        retired.m_lifecycle.when_finished(finish_notice{std::weak_ptr<bool>(m_alive), retired.m_executor, *this});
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
