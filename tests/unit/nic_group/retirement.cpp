#include "fixture.h"
#include "retirement_support.h"

#include "mdnspp/detail/server_lifecycle.h"
#include "mdnspp/detail/nic_group_retirement.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <thread>
#include <cstdint>
#include <utility>
#include <system_error>

using namespace mdnspp;

namespace {

using retirement = detail::retired_servers<inproc_test_policy>;

struct tracked_server
{
    explicit tracked_server(group_fixture &f)
        : tracked_server(f, std::make_shared<int32_t>(0))
    {
    }

    tracked_server(group_fixture &f, std::shared_ptr<int32_t> token)
        : alive(token)
        , server(std::make_unique<inproc_server>(f.executor, make_service("svc._test._tcp.local."),
                                                 holding(std::move(token))))
    {
    }

    std::weak_ptr<int32_t> alive;
    std::unique_ptr<inproc_server> server;
};

}

TEST_CASE("a retired server is not polled while its completion handler runs", "[nic_group][retirement]")
{
    group_fixture f;
    retirement retired;
    tracked_server tracked{f};
    std::error_code nested;
    tracked.server->async_start({}, [&](std::error_code) { f.executor.drain(nested); });
    f.advance_to_live();

    retired.retire(std::move(tracked.server));
    f.executor.drain();

    CHECK(nested == std::error_code{});
    CHECK(tracked.alive.expired());
}

TEST_CASE("a retired server lives until its teardown ran", "[nic_group][retirement]")
{
    group_fixture f;
    retirement retired;
    tracked_server tracked{f};
    tracked.server->async_start();
    f.advance_to_live();

    retired.retire(std::move(tracked.server));
    CHECK_FALSE(tracked.alive.expired());
    f.executor.drain();

    CHECK(tracked.alive.expired());
}

TEST_CASE("a server retired after it finished is destroyed", "[nic_group][retirement]")
{
    group_fixture f;
    retirement retired;
    tracked_server tracked{f};
    tracked.server->async_start();
    f.advance_to_live();
    tracked.server->stop();
    f.executor.drain();
    REQUIRE_FALSE(tracked.alive.expired());

    retired.retire(std::move(tracked.server));
    f.executor.drain();

    CHECK(tracked.alive.expired());
}

TEST_CASE("a lifecycle notifies once it finished, after its completion handler returned", "[nic_group][retirement]")
{
    detail::server_lifecycle lifecycle;
    int32_t notified = 0;
    bool notified_in_handler = true;
    bool finished_in_notice = false;
    move_only_function<void()> notify = [&]
    {
        ++notified;
        finished_in_notice = lifecycle.finished();
    };
    lifecycle.arm({}, [&](std::error_code) { notified_in_handler = notified > 0; });
    lifecycle.when_finished(notify);

    lifecycle.complete_done({});
    lifecycle.complete_done({});

    CHECK_FALSE(notified_in_handler);
    CHECK(finished_in_notice);
    CHECK(notified == 1);
}

TEST_CASE("a lifecycle that already finished refuses a notification", "[nic_group][retirement]")
{
    detail::server_lifecycle lifecycle;
    int32_t notified = 0;
    move_only_function<void()> notify = [&] { ++notified; };
    lifecycle.complete_done({});

    const bool stored = lifecycle.when_finished(notify);

    CHECK_FALSE(stored);
    CHECK(notified == 0);
}

TEST_CASE("a notification registered while the lifecycle completes on another thread runs once or is refused",
          "[nic_group][retirement]")
{
    for(int32_t round = 0; round < 64; ++round)
    {
        detail::server_lifecycle lifecycle;
        int32_t notified = 0;
        move_only_function<void()> notify = [&notified] { ++notified; };
        std::thread completer{[&lifecycle] { lifecycle.complete_done({}); }};
        const bool stored = lifecycle.when_finished(notify);
        completer.join();
        CHECK(notified == (stored ? 1 : 0));
    }
}

TEST_CASE("a refused notification stays with the caller", "[nic_group][retirement]")
{
    detail::server_lifecycle lifecycle;
    int32_t notified = 0;
    move_only_function<void()> notify = [&notified] { ++notified; };
    lifecycle.complete_done({});

    REQUIRE_FALSE(lifecycle.when_finished(notify));
    REQUIRE(notify);
    notify();

    CHECK(notified == 1);
}

TEST_CASE("a stored notification runs once when the lifecycle finishes", "[nic_group][retirement]")
{
    detail::server_lifecycle lifecycle;
    int32_t notified = 0;
    move_only_function<void()> notify = [&notified] { ++notified; };

    REQUIRE(lifecycle.when_finished(notify));
    CHECK(notified == 0);
    lifecycle.complete_done({});
    lifecycle.complete_done({});

    CHECK(notified == 1);
}
