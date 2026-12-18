#ifndef HPP_GUARD_MDNSPP_INPROC_INPROC_EXECUTOR_H
#define HPP_GUARD_MDNSPP_INPROC_INPROC_EXECUTOR_H

#include "mdnspp/inproc/inproc_bus.h"

#include "mdnspp/inproc/detail/inproc_ingress.h"

#include "mdnspp/detail/compat.h"

#include "mdnspp/mdns_error.h"

#include <deque>
#include <atomic>
#include <chrono>
#include <thread>
#include <vector>
#include <cstddef>
#include <algorithm>
#include <functional>
#include <system_error>

namespace mdnspp::inproc {

template <typename Clock>
class inproc_timer_base
{
public:
    virtual ~inproc_timer_base() = default;

    virtual bool try_fire(typename Clock::time_point now) = 0;
};

template <typename Clock = std::chrono::steady_clock>
class inproc_executor
{
public:
    static constexpr std::size_t max_drain_steps = 100000;

    explicit inproc_executor(inproc_bus<Clock> &bus)
        : m_bus(bus)
        , m_stopped{false}
        , m_timers()
        , m_ingress()
        , m_posted_cbs()
    {
    }

    // Discarded work may own timers and peers of this executor, and destroying it may post more, so repeat until both
    // queues are empty; the closures are destroyed outside the queues and with no ingress lock held.
    ~inproc_executor()
    {
        for(;;)
        {
            m_ingress.drain_into(m_posted_cbs);
            if(m_posted_cbs.empty())
                return;
            std::deque<detail::move_only_function<void()>> discarded;
            discarded.swap(m_posted_cbs);
        }
    }

    inproc_executor(const inproc_executor &) = delete;
    inproc_executor &operator=(const inproc_executor &) = delete;
    inproc_executor(inproc_executor &&) = delete;
    inproc_executor &operator=(inproc_executor &&) = delete;

    void post(detail::move_only_function<void()> fn)
    {
        m_ingress.push(std::move(fn));
    }

    bool step()
    {
        m_ingress.drain_into(m_posted_cbs);
        if(!m_posted_cbs.empty())
        {
            auto fn = std::move(m_posted_cbs.front());
            m_posted_cbs.pop_front();
            fn();
            return true;
        }

        const auto now = Clock::now();
        for(inproc_timer_base<Clock> &t : m_timers)
        {
            if(t.try_fire(now))
                return true;
        }

        if(m_bus.deliver_one())
            return true;

        return false;
    }

    void drain(std::error_code &ec)
    {
        ec.clear();
        std::size_t steps = 0;
        while(step())
        {
            if(++steps == max_drain_steps)
            {
                ec = make_error_code(mdns_error::timeout);
                return;
            }
        }
    }

    void drain()
    {
        std::error_code ec;
        drain(ec);
        if(ec)
            throw std::system_error(ec, "mdnspp::inproc::inproc_executor::drain");
    }

    void run(std::error_code &ec)
    {
        ec.clear();
        while(!m_stopped.load(std::memory_order_acquire))
        {
            drain(ec);
            if(ec)
                return;
            std::this_thread::sleep_for(std::chrono::milliseconds{1});
        }
    }

    void run()
    {
        std::error_code ec;
        run(ec);
        if(ec)
            throw std::system_error(ec, "mdnspp::inproc::inproc_executor::run");
    }

    void stop()
    {
        m_stopped.store(true, std::memory_order_release);
    }

    void register_timer(inproc_timer_base<Clock> &t)
    {
        if(std::ranges::none_of(m_timers, [&t](const inproc_timer_base<Clock> &e) { return &e == &t; }))
            m_timers.push_back(t);
    }

    void deregister_timer(inproc_timer_base<Clock> &t) noexcept
    {
        std::erase_if(m_timers, [&t](const inproc_timer_base<Clock> &e) { return &e == &t; });
    }

    inproc_bus<Clock> &bus() noexcept { return m_bus; }

private:
    inproc_bus<Clock> &m_bus;
    std::atomic<bool> m_stopped;
    std::vector<std::reference_wrapper<inproc_timer_base<Clock>>> m_timers;
    detail::inproc_ingress m_ingress;
    std::deque<detail::move_only_function<void()>> m_posted_cbs;
};

}

#endif
