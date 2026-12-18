#ifndef HPP_GUARD_MDNSPP_TIMER_CONTRACT_RIGS_H
#define HPP_GUARD_MDNSPP_TIMER_CONTRACT_RIGS_H

#ifdef MDNSPP_HAS_ASIO
#include "timer_contract/asio_rig.h"
#endif

#include "mdnspp/inproc/inproc_bus.h"
#include "mdnspp/inproc/inproc_timer.h"
#include "mdnspp/inproc/inproc_executor.h"

#include "mdnspp/testing/mock_timer.h"
#include "mdnspp/testing/test_clock.h"
#include "mdnspp/testing/mock_executor.h"

#include "mdnspp/default/default_timer.h"

#include <chrono>
#include <memory>
#include <thread>
#include <vector>
#include <system_error>

namespace timer_contract {

using completions = std::vector<std::error_code>;

inline constexpr std::chrono::milliseconds short_wait{50};
inline constexpr std::chrono::milliseconds long_wait{1000};

inline bool once_aborted(const completions &seen)
{
    return seen.size() == 1 && seen.front() == std::make_error_code(std::errc::operation_canceled);
}

inline bool once_succeeded(const completions &seen)
{
    return seen.size() == 1 && !seen.front();
}

struct default_rig
{
    default_rig()
        : ctx()
        , timer(std::make_unique<mdnspp::default_timer>(ctx))
    {
    }

    void drain()
    {
        bool ran = false;
        ctx.post([&ran] { ran = true; });
        while(!ran)
            ctx.poll_one();
    }

    void fire()
    {
        std::this_thread::sleep_for(short_wait);
        ctx.fire_expired_timers();
    }

    mdnspp::default_context ctx;
    std::unique_ptr<mdnspp::default_timer> timer;
};

struct inproc_rig
{
    inproc_rig()
        : clock_scope()
        , bus()
        , ex(bus)
        , timer(std::make_unique<mdnspp::inproc::inproc_timer<mdnspp::testing::test_clock>>(ex))
    {
    }

    void drain() { ex.drain(); }

    void fire()
    {
        mdnspp::testing::test_clock::advance(short_wait);
        ex.drain();
    }

    mdnspp::testing::scoped_test_clock clock_scope;
    mdnspp::inproc::inproc_bus<mdnspp::testing::test_clock> bus;
    mdnspp::inproc::inproc_executor<mdnspp::testing::test_clock> ex;
    std::unique_ptr<mdnspp::inproc::inproc_timer<mdnspp::testing::test_clock>> timer;
};

struct mock_rig
{
    mock_rig()
        : ex()
        , timer(std::make_unique<mdnspp::testing::mock_timer>(ex))
    {
    }

    void drain() { ex.drain_posted(); }

    void fire() { timer->fire(); }

    mdnspp::testing::mock_executor ex;
    std::unique_ptr<mdnspp::testing::mock_timer> timer;
};

#ifdef MDNSPP_HAS_ASIO
#define TIMER_CONTRACT_RIGS \
    timer_contract::default_rig, timer_contract::inproc_rig, timer_contract::mock_rig, timer_contract::asio_rig
#else
#define TIMER_CONTRACT_RIGS timer_contract::default_rig, timer_contract::inproc_rig, timer_contract::mock_rig
#endif

}

#endif
