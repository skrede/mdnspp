#include "server/fixture.h"

#include "mdnspp/detail/server_lifecycle.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <string>
#include <vector>
#include <cstdint>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::testing;

namespace {

using test_server = basic_service_server<mock_policy>;

struct completion_rig
{
    completion_rig()
        : clock_scope{}
        , ex{}
        , server{std::make_unique<test_server>(ex, make_test_info())}
    {
    }

    mdnspp::testing::scoped_test_clock clock_scope;
    mock_executor ex;
    std::unique_ptr<test_server> server;
};

server_completion_handler record_order(std::vector<std::string> &order, std::string name, completion &into)
{
    return [&order, name = std::move(name), &into](std::error_code ec)
    {
        order.push_back(name);
        record_into(into)(ec);
    };
}

}

TEST_CASE("destroying a starting server posts on_ready then on_done with operation_canceled", "[lifetime][server]")
{
    completion_rig rig;
    std::vector<std::string> order;
    completion ready;
    completion done;
    REQUIRE(rig.server->async_start(record_order(order, "ready", ready), record_order(order, "done", done)));

    rig.server.reset();
    CHECK(order.empty());

    rig.ex.drain_posted();
    CHECK(order == std::vector<std::string>{"ready", "done"});
    CHECK(ready.calls == 1);
    CHECK(ready.ec == std::errc::operation_canceled);
    CHECK(done.calls == 1);
    CHECK(done.ec == std::errc::operation_canceled);
}

TEST_CASE("destroying a live server posts its pending on_done", "[lifetime][server]")
{
    completion_rig rig;
    completion ready;
    completion done;
    REQUIRE(rig.server->async_start(record_into(ready), record_into(done)));
    advance_to_live(*rig.server);
    REQUIRE(ready.calls == 1);

    rig.server.reset();
    CHECK(done.calls == 0);

    rig.ex.drain_posted();
    CHECK(ready.calls == 1);
    CHECK_FALSE(ready.ec);
    CHECK(done.calls == 1);
    CHECK(done.ec == std::errc::operation_canceled);
}

TEST_CASE("a rejected second start posts on_ready then on_done with operation_in_progress", "[lifetime][server]")
{
    completion_rig rig;
    std::vector<std::string> order;
    completion first_ready;
    completion first_done;
    completion ready;
    completion done;
    REQUIRE(rig.server->async_start(record_into(first_ready), record_into(first_done)));
    CHECK_FALSE(rig.server->async_start(record_order(order, "ready", ready), record_order(order, "done", done)));
    CHECK(order.empty());

    rig.ex.drain_posted();
    CHECK(order == std::vector<std::string>{"ready", "done"});
    CHECK(ready.calls == 1);
    CHECK(ready.ec == std::errc::operation_in_progress);
    CHECK(done.calls == 1);
    CHECK(done.ec == std::errc::operation_in_progress);
    CHECK(first_ready.calls == 0);
    CHECK(first_done.calls == 0);
}

TEST_CASE("a rejected second start completes after the server is destroyed", "[lifetime][server]")
{
    completion_rig rig;
    std::vector<std::string> order;
    completion first;
    completion second;
    completion second_done;
    CHECK(rig.server->async_start(record_into(first)));
    CHECK_FALSE(
        rig.server->async_start(record_order(order, "ready", second), record_order(order, "done", second_done)));

    rig.server.reset();
    rig.ex.drain_posted();

    CHECK(order == std::vector<std::string>{"ready", "done"});
    CHECK(second.calls == 1);
    CHECK(second.ec == std::errc::operation_in_progress);
    CHECK(second_done.calls == 1);
    CHECK(second_done.ec == std::errc::operation_in_progress);
    CHECK(first.calls == 1);
    CHECK(first.ec == std::errc::operation_canceled);
}

TEST_CASE("a start after stop is rejected and completes after the server is destroyed", "[lifetime][server]")
{
    completion_rig rig;
    std::vector<std::string> order;
    completion after_stop;
    completion after_stop_done;
    rig.server->stop();
    CHECK_FALSE(rig.server->async_start(record_order(order, "ready", after_stop),
                                        record_order(order, "done", after_stop_done)));

    rig.server.reset();
    rig.ex.drain_posted();

    CHECK(order == std::vector<std::string>{"ready", "done"});
    CHECK(after_stop.calls == 1);
    CHECK(after_stop.ec == std::errc::invalid_argument);
    CHECK(after_stop_done.calls == 1);
    CHECK(after_stop_done.ec == std::errc::invalid_argument);
}

TEST_CASE("taking the pending completions finishes the lifecycle before they run", "[lifetime][server]")
{
    detail::server_lifecycle lifecycle;
    completion ready;
    completion done;
    int32_t notified = 0;
    mdnspp::move_only_function<void()> notify = [&notified] { ++notified; };
    lifecycle.arm(record_into(ready), record_into(done));
    REQUIRE(lifecycle.when_finished(notify));

    auto pending = lifecycle.take_pending(std::make_error_code(std::errc::operation_canceled));
    CHECK(lifecycle.finished());
    CHECK(notified == 1);
    CHECK(ready.calls == 0);
    CHECK(done.calls == 0);

    REQUIRE(pending);
    pending();
    CHECK(ready.ec == std::errc::operation_canceled);
    CHECK(done.ec == std::errc::operation_canceled);
    CHECK_FALSE(lifecycle.take_pending(std::make_error_code(std::errc::operation_canceled)));
}
