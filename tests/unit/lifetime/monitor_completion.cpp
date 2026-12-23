#include "monitor/fixture.h"

#include "mdnspp/testing/test_clock.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <string>
#include <vector>
#include <cstdint>
#include <string_view>
#include <system_error>

namespace {

struct counted_outcome
{
    counted_outcome()
        : calls{0}
        , ec{}
    {
    }

    mdnspp::monitor_completion_handler handler()
    {
        return [this](std::error_code result)
        {
            ++calls;
            ec = result;
        };
    }

    int32_t calls;
    std::error_code ec;
};

struct monitor_rig
{
    monitor_rig()
        : clock_scope{}
        , ex{}
        , contexts{}
        , found{0}
        , mon{std::make_unique<test_monitor>(ex, options())}
    {
        mon->watch("_http._tcp.local");
        ex.drain_posted();
    }

    void start(mdnspp::monitor_completion_handler on_done)
    {
        mon->async_start(std::move(on_done));
        ex.drain_posted();
        REQUIRE(mon->scheduler_timer_for_test().has_pending());
    }

    void fail(std::errc code)
    {
        mon->socket().inject_error(std::make_error_code(code));
        ex.drain_posted();
    }

    mdnspp::testing::scoped_test_clock clock_scope;
    mock_executor ex;
    std::vector<std::string> contexts;
    uint32_t found;
    std::unique_ptr<test_monitor> mon;

private:
    mdnspp::monitor_options options()
    {
        mdnspp::monitor_options opts;
        opts.on_found = [this](const mdnspp::resolved_service &) { ++found; };
        opts.on_error = [this](std::error_code, std::string_view where) { contexts.emplace_back(where); };
        return opts;
    }
};

}

TEST_CASE("destroying a monitor posts its pending completion with operation_canceled", "[lifetime][monitor]")
{
    monitor_rig rig;
    counted_outcome done;
    rig.start(done.handler());

    rig.mon.reset();
    CHECK(done.calls == 0);

    rig.ex.drain_posted();
    CHECK(done.calls == 1);
    CHECK(done.ec == std::errc::operation_canceled);
}

TEST_CASE("a rejected second start still completes after the monitor is destroyed", "[lifetime][monitor]")
{
    monitor_rig rig;
    counted_outcome first;
    counted_outcome second;
    rig.start(first.handler());
    rig.mon->async_start(second.handler());

    rig.mon.reset();
    rig.ex.drain_posted();

    CHECK(second.calls == 1);
    CHECK(second.ec == std::errc::operation_in_progress);
    CHECK(first.calls == 1);
    CHECK(first.ec == std::errc::operation_canceled);
}

TEST_CASE("a fatal receive error stops the monitor and completes it once with the error",
          "[lifetime][monitor][fatal]")
{
    monitor_rig rig;
    counted_outcome done;
    rig.start(done.handler());
    rig.fail(std::errc::bad_file_descriptor);

    CHECK(done.calls == 1);
    CHECK(done.ec == std::errc::bad_file_descriptor);
    CHECK(rig.contexts.empty());
    CHECK_FALSE(rig.mon->scheduler_timer_for_test().has_pending());
}

TEST_CASE("stop and a fatal receive error complete the monitor once, first one wins", "[lifetime][monitor][fatal]")
{
    monitor_rig rig;
    counted_outcome done;
    rig.start(done.handler());
    SECTION("stop first")
    {
        rig.mon->stop();
        rig.fail(std::errc::bad_file_descriptor);
        CHECK_FALSE(done.ec);
    }
    SECTION("fatal error first")
    {
        rig.mon->socket().inject_error(std::make_error_code(std::errc::bad_file_descriptor));
        rig.mon->stop();
        rig.ex.drain_posted();
        CHECK(done.ec == std::errc::bad_file_descriptor);
    }
    CHECK(done.calls == 1);
    CHECK(rig.contexts.empty());
}

TEST_CASE("a fatal receive error without a handler stops the monitor and invokes nothing",
          "[lifetime][monitor][fatal]")
{
    monitor_rig rig;
    rig.start({});
    rig.fail(std::errc::bad_file_descriptor);
    rig.mon->socket().inject_receive(default_sender(),
                                     make_ptr_packet("_http._tcp.local", "Alpha._http._tcp.local", "alpha.local",
                                                     "192.0.2.10"));
    rig.ex.drain_posted();

    CHECK(rig.contexts.empty());
    CHECK(rig.found == 0);
    CHECK(rig.mon->socket().queue_empty());
    CHECK_FALSE(rig.mon->scheduler_timer_for_test().has_pending());
}
