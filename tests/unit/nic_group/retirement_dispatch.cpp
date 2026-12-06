#include "fixture.h"

#include "mdnspp/detail/nic_group_retirement.h"

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <memory>
#include <thread>
#include <cstdint>
#include <utility>
#include <string_view>
#include <system_error>

namespace {

thread_local bool on_executor_thread = false;
thread_local int32_t post_count = 0;

// Runs a post at once on a thread that drives the executor, as asio's dispatch does.
struct dispatching_policy : inproc_test_policy
{
    static void post(executor_type ex, detail::move_only_function<void()> fn)
    {
        ++post_count;
        if(on_executor_thread)
            fn();
        else
            inproc_test_policy::post(ex, std::move(fn));
    }
};

using dispatching_server = basic_service_server<dispatching_policy>;
using dispatch_retirement = detail::retired_servers<dispatching_policy>;

struct executor_thread_scope
{
    executor_thread_scope()
    {
        on_executor_thread = true;
    }

    ~executor_thread_scope()
    {
        on_executor_thread = false;
    }

    executor_thread_scope(const executor_thread_scope &) = delete;
    executor_thread_scope &operator=(const executor_thread_scope &) = delete;
};

service_options holding(std::shared_ptr<int32_t> token)
{
    service_options opts;
    opts.on_error = [token = std::move(token)](std::error_code, std::string_view) {};
    return opts;
}

struct live_server
{
    explicit live_server(group_fixture &f)
        : live_server(f, std::make_shared<int32_t>(0))
    {
    }

    live_server(group_fixture &f, std::shared_ptr<int32_t> token)
        : alive(token)
        , server(std::make_unique<dispatching_server>(f.executor, make_service("svc._test._tcp.local."),
                                                      holding(std::move(token))))
    {
        server->async_start();
        f.advance_to_live();
    }

    std::weak_ptr<int32_t> alive;
    std::unique_ptr<dispatching_server> server;
};

bool step_on_other_thread(group_fixture &f)
{
    bool ran = false;
    std::thread stepper{[&] { ran = f.executor.step(); }};
    stepper.join();
    return ran;
}

void race_round(group_fixture &f, dispatch_retirement &retired, live_server &live, int32_t yields)
{
    std::atomic<bool> go{false};
    std::thread completer{[&]
    {
        while(!go.load(std::memory_order_acquire))
            std::this_thread::yield();
        executor_thread_scope scope;
        f.executor.step();
    }};
    go.store(true, std::memory_order_release);
    for(int32_t i = 0; i < yields; ++i)
        std::this_thread::yield();
    {
        executor_thread_scope scope;
        retired.retire(std::move(live.server));
    }
    completer.join();
}

}

TEST_CASE("a server finished on another thread is destroyed by its retirement when post runs inline",
          "[nic_group][retirement]")
{
    group_fixture f;
    dispatch_retirement retired;
    live_server live{f};
    live.server->stop();
    REQUIRE(step_on_other_thread(f));
    REQUIRE_FALSE(live.alive.expired());

    {
        executor_thread_scope scope;
        retired.retire(std::move(live.server));
    }

    CHECK(live.alive.expired());
}

TEST_CASE("a server retired before its teardown is destroyed by an inline prune on the completing thread",
          "[nic_group][retirement]")
{
    group_fixture f;
    dispatch_retirement retired;
    live_server live{f};
    retired.retire(std::move(live.server));
    REQUIRE_FALSE(live.alive.expired());

    std::thread completer{[&f]
    {
        executor_thread_scope scope;
        f.executor.step();
    }};
    completer.join();

    CHECK(live.alive.expired());
}

TEST_CASE("a retirement racing a teardown on another thread destroys the server when post runs inline",
          "[nic_group][retirement]")
{
    for(int32_t round = 0; round < 64; ++round)
    {
        group_fixture f;
        dispatch_retirement retired;
        live_server live{f};
        live.server->stop();

        race_round(f, retired, live, round * 64);
        f.executor.drain();

        CHECK(live.alive.expired());
    }
}

TEST_CASE("a retirement destroyed with an unfinished server posts nothing", "[nic_group][retirement]")
{
    group_fixture f;
    auto retired = std::make_unique<dispatch_retirement>();
    live_server live{f};
    retired->retire(std::move(live.server));
    const int32_t posted = post_count;

    retired.reset();

    CHECK(post_count == posted);
    CHECK(live.alive.expired());
    CHECK_NOTHROW(f.executor.drain());
}
