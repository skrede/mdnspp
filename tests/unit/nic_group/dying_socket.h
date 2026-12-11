#ifndef HPP_GUARD_MDNSPP_NIC_GROUP_DYING_SOCKET_H
#define HPP_GUARD_MDNSPP_NIC_GROUP_DYING_SOCKET_H

#include "mdnspp/inproc/inproc_policy.h"
#include "mdnspp/inproc/inproc_socket.h"
#include "mdnspp/inproc/inproc_executor.h"
#include "mdnspp/inproc/inproc_socket_options.h"

#include "mdnspp/testing/test_clock.h"

#include "mdnspp/policy.h"

#include "mdnspp/detail/compat.h"

#include <map>
#include <span>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <functional>
#include <system_error>

// An in-process socket whose receive fails with an injected error once the interface its options name is marked dead.
// A receive armed before the kill stays pending until the next packet, so a test sends one to reach the failure.
class dying_socket : public mdnspp::inproc::inproc_socket<mdnspp::testing::test_clock>
{
    using base = mdnspp::inproc::inproc_socket<mdnspp::testing::test_clock>;
    using executor = mdnspp::inproc::inproc_executor<mdnspp::testing::test_clock>;
    using socket_options = mdnspp::inproc::inproc_socket_options;
    using receive_handler = mdnspp::detail::move_only_function<void(std::error_code, const mdnspp::recv_metadata &,
                                                                     std::span<std::byte>)>;

public:
    explicit dying_socket(executor &ex)
        : base(ex)
        , m_ex(ex)
    {
    }

    dying_socket(executor &ex, std::error_code &ec)
        : base(ex, ec)
        , m_ex(ex)
    {
    }

    dying_socket(executor &ex, const socket_options &opts)
        : base(ex, opts)
        , m_ex(ex)
    {
    }

    dying_socket(executor &ex, const socket_options &opts, std::error_code &ec)
        : base(ex, opts, ec)
        , m_ex(ex)
    {
    }

    void async_receive(receive_handler handler)
    {
        const auto it = dead().find(options().interface_index.value_or(0));
        if(it == dead().end())
            return base::async_receive(std::move(handler));
        m_ex.get().post([handler = std::move(handler), ec = it->second]() mutable
        {
            ++failures();
            handler(ec, mdnspp::recv_metadata{}, {});
        });
    }

    static void kill(uint32_t interface_index, std::error_code ec)
    {
        dead()[interface_index] = ec;
    }

    static void reset()
    {
        dead().clear();
        failures() = 0;
    }

    static int32_t &failures()
    {
        static int32_t count = 0;
        return count;
    }

private:
    std::reference_wrapper<executor> m_ex;

    static std::map<uint32_t, std::error_code> &dead()
    {
        static std::map<uint32_t, std::error_code> interfaces;
        return interfaces;
    }
};

struct dying_policy : mdnspp::inproc::inproc_policy<mdnspp::testing::test_clock>
{
    using socket_type = dying_socket;
};

struct dying_scope
{
    dying_scope()
    {
        dying_socket::reset();
    }

    ~dying_scope()
    {
        dying_socket::reset();
    }

    dying_scope(const dying_scope &) = delete;
    dying_scope &operator=(const dying_scope &) = delete;
};

#endif
