#include "server/fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <string>
#include <vector>
#include <utility>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::testing;

namespace {

using test_server = basic_service_server<mock_policy>;
using names = std::vector<std::string>;

enum class victim
{
    on_ready,
    on_done
};

struct destroying_rig
{
    explicit destroying_rig(victim target)
        : clock_scope{}
        , ex{}
        , server{std::make_unique<test_server>(ex, make_test_info())}
        , who{target}
        , order{}
        , ready{}
        , done{}
    {
    }

    server_completion_handler handler(std::string name, completion &into, victim role)
    {
        return [this, name = std::move(name), &into, role](std::error_code ec)
        {
            order.push_back(name);
            record_into(into)(ec);
            if(role == who)
                server.reset();
        };
    }

    void start()
    {
        server->async_start(handler("ready", ready, victim::on_ready), handler("done", done, victim::on_done));
    }

    void drain_after(std::error_code ec)
    {
        server->socket().inject_error(ec);
        ex.drain_posted();
    }

    void stop()
    {
        server->stop();
        ex.drain_posted();
    }

    mdnspp::testing::scoped_test_clock clock_scope;
    mock_executor ex;
    std::unique_ptr<test_server> server;
    victim who;
    names order;
    completion ready;
    completion done;
};

void check_each_ran_once(const destroying_rig &rig)
{
    CHECK(rig.order == names{"ready", "done"});
    CHECK(rig.ready.calls == 1);
    CHECK(rig.done.calls == 1);
    CHECK(rig.server == nullptr);
}

}

TEST_CASE("on_ready destroying the server during a stop while probing completes on_done canceled",
          "[lifetime][server][destroy]")
{
    destroying_rig rig{victim::on_ready};
    rig.start();
    rig.server->timer().fire();
    rig.stop();
    check_each_ran_once(rig);
    CHECK(rig.ready.ec == std::errc::operation_canceled);
    CHECK(rig.done.ec == std::errc::operation_canceled);
}

TEST_CASE("on_ready destroying the server after a fatal receive error while probing completes on_done canceled",
          "[lifetime][server][destroy]")
{
    destroying_rig rig{victim::on_ready};
    rig.start();
    rig.server->timer().fire();
    rig.drain_after(std::make_error_code(std::errc::bad_file_descriptor));
    check_each_ran_once(rig);
    CHECK(rig.ready.ec == std::errc::bad_file_descriptor);
    CHECK(rig.done.ec == std::errc::operation_canceled);
}

TEST_CASE("on_ready destroying the server after a probe conflict completes on_done canceled",
          "[lifetime][server][destroy]")
{
    destroying_rig rig{victim::on_ready};
    rig.start();
    rig.server->timer().fire();
    rig.server->socket().inject_receive(endpoint{"192.168.1.50", 5353}, make_conflict_response(make_test_info()));
    rig.ex.drain_posted();
    check_each_ran_once(rig);
    CHECK(rig.ready.ec == mdns_error::probe_conflict);
    CHECK(rig.done.ec == std::errc::operation_canceled);
}

TEST_CASE("on_ready destroying the server once it is live completes on_done canceled", "[lifetime][server][destroy]")
{
    destroying_rig rig{victim::on_ready};
    rig.start();
    advance_to_live(*rig.server);
    CHECK(rig.ready.calls == 1);
    CHECK_FALSE(rig.ready.ec);
    rig.ex.drain_posted();
    check_each_ran_once(rig);
    CHECK(rig.done.ec == std::errc::operation_canceled);
}

TEST_CASE("on_done destroying the server during a stop completes once", "[lifetime][server][destroy]")
{
    destroying_rig rig{victim::on_done};
    rig.start();
    advance_to_live(*rig.server);
    rig.stop();
    check_each_ran_once(rig);
    CHECK_FALSE(rig.done.ec);
}

TEST_CASE("on_done destroying the server after a fatal receive error completes once", "[lifetime][server][destroy]")
{
    destroying_rig rig{victim::on_done};
    rig.start();
    advance_to_live(*rig.server);
    rig.drain_after(std::make_error_code(std::errc::bad_file_descriptor));
    check_each_ran_once(rig);
    CHECK(rig.done.ec == std::errc::bad_file_descriptor);
}
