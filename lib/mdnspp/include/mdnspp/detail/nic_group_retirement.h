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

namespace mdnspp::detail {

template <policy_like P>
class retired_servers
{
    using server_ptr = std::unique_ptr<basic_service_server<P>>;

public:
    retired_servers()
        : m_alive(std::make_shared<bool>(true))
        , m_polling(false)
    {
    }

    ~retired_servers()
    {
        m_alive.reset();
    }

    // A server's destructor drops the teardown that sends its goodbye, so a stopped server lives until it ran.
    void retire(server_ptr server)
    {
        server->stop();
        const typename P::executor_type executor = server->m_executor;
        bool start_polling;
        {
            std::lock_guard lock(m_mutex);
            m_servers.push_back(std::move(server));
            start_polling = !std::exchange(m_polling, true);
        }
        if(start_polling)
            post_prune(executor);
    }

private:
    std::shared_ptr<bool> m_alive;
    std::mutex m_mutex;
    std::vector<server_ptr> m_servers;
    bool m_polling;

    void post_prune(typename P::executor_type executor)
    {
        P::post(executor, [guard = std::weak_ptr<bool>(m_alive), this]
        {
            if(!guard.lock()) return;
            prune();
        });
    }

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
        m_polling = !m_servers.empty();
        if(m_polling)
            post_prune(m_servers.front()->m_executor);
    }
};

}

#endif
