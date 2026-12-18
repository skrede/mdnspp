#include "fixture.h"

#include "support/failure_injection.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <string_view>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::testing;

using mdnspp::test_support::failure_injection;

namespace {

service_options recording_error(std::error_code &received_ec, std::string &received_context)
{
    service_options opts;
    opts.on_error = [&received_ec, &received_context](std::error_code ec, std::string_view ctx)
    {
        received_ec = ec;
        received_context = std::string(ctx);
    };
    return opts;
}

}

SCENARIO("service_options with designated initializers", "[service_server][service_options]")
{
    GIVEN("a mock_executor")
    {
        mock_executor ex;
        bool query_called = false;

        WHEN("server is constructed with designated initializer service_options")
        {
            basic_service_server<mock_policy> server{ex, make_test_info(), service_options{
                .on_query = [&](const endpoint &, dns_type, response_mode) { query_called = true; },
                .announce_count = 5
            }};

            THEN("the server is constructed successfully")
            {
                REQUIRE(server.socket().queue_empty());
            }
        }
    }
}

SCENARIO("constructor with socket_options and service_options", "[service_server][constructor]")
{
    GIVEN("a mock_executor with socket_options and service_options")
    {
        mock_executor ex;
        socket_options sock_opts{.interface_address = "10.0.0.1"};

        WHEN("server is constructed with both option types")
        {
            basic_service_server<mock_policy> server{ex, make_test_info(), service_options{.announce_count = 3},
                                                     sock_opts};

            THEN("the server is constructed successfully")
            {
                REQUIRE(server.socket().options().interface_address == "10.0.0.1");
            }
        }
    }
}

SCENARIO("on_error callback fires on send failure", "[service_server][on_error]")
{
    GIVEN("a service_server with on_error callback and send failure injection")
    {
        std::error_code received_ec;
        std::string received_context;
        server_fixture f{make_test_info(), recording_error(received_ec, received_context)};
        const failure_injection injected{false, true};

        WHEN("the server starts and attempts to send a probe")
        {
            f.start();
            f.fire();

            THEN("on_error was called with a non-empty context string")
            {
                REQUIRE(received_ec);
                REQUIRE(received_ec == std::errc::network_unreachable);
                REQUIRE_FALSE(received_context.empty());
            }
        }
    }
}

SCENARIO("stop-then-destroy is safe without draining posted work", "[service_server][stop-destroy-safety]")
{
    GIVEN("a service_server in a scoped block")
    {
        mock_executor ex;

        WHEN("the server is created, started, stopped, and destroyed without draining")
        {
            THEN("no crash occurs (posted lambda becomes a no-op via weak_ptr sentinel)")
            {
                REQUIRE_NOTHROW([&]()
                {
                    basic_service_server<mock_policy> server{ex, make_test_info()};
                    server.async_start();
                    advance_to_live(server);
                    server.stop();
                }());

                // The destructor reset the alive guard, so the still-queued teardown is a no-op.
                REQUIRE_NOTHROW(ex.drain_posted());
            }
        }
    }
}
