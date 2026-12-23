#include "identity_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <cstdint>
#include <utility>
#include <optional>
#include <string_view>

using namespace mdnspp;

namespace {

void give_up_sections(server_fixture &f)
{
    THEN("on_ready fires with probe_conflict")
    {
        check_failed_with(f.ready, mdns_error::probe_conflict);
    }

    AND_THEN("the full teardown runs and on_done fires with success")
    {
        check_succeeded(f.done);
    }

    AND_THEN("a later stop() does not fire on_done a second time")
    {
        REQUIRE_NOTHROW(f.server.stop());
        f.ex.drain_posted();
        REQUIRE(f.done.fired);
    }
}

void renamed_retry_sections(server_fixture &f, const conflict_log &log)
{
    THEN("on_conflict was called with attempt=0")
    {
        REQUIRE(log.called);
        REQUIRE(log.attempt == 0);
    }

    AND_THEN("server restarts probing and eventually reaches live state")
    {
        advance_to_live(f.server);
        check_succeeded(f.ready);
    }
}

void renamed_update_sections(server_fixture &f)
{
    WHEN("update_service_info changes the service name")
    {
        f.update(renamed_info());

        THEN("only the withdrawal of the old name is sent before probing (RFC 6762 section 8.4)")
        {
            REQUIRE(f.sent().size() == 1);
            REQUIRE(is_withdrawal(f.sent().front()));

            AND_WHEN("the probe sequence completes")
            {
                advance_to_live(f.server);

                THEN("probes for the new name were sent before announcements")
                {
                    REQUIRE(f.sent().size() > 2);
                    REQUIRE(flags_of(f.sent()[1]) == 0x0000);
                    REQUIRE(flags_of(f.sent().back()) == 0x8400);
                }
            }
        }
    }
}

}

SCENARIO("conflict detected from incoming response during probing", "[service_server][conflict]")
{
    GIVEN("a service_server with on_ready but no on_conflict callback, and a conflict response enqueued")
    {
        server_fixture f;

        WHEN("async_start is called")
        {
            f.start(record_into(f.ready));
            f.hear_after_first_probe(make_conflict_response(make_test_info()));

            THEN("on_ready fires with probe_conflict error")
            {
                check_failed_with(f.ready, mdns_error::probe_conflict);
            }
        }
    }
}

SCENARIO("conflict callback can rename and retry probing", "[service_server][conflict][retry]")
{
    GIVEN("a service_server with on_conflict that renames")
    {
        conflict_log log;
        server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};

        WHEN("async_start is called and conflict is detected")
        {
            f.start(record_into(f.ready));
            f.hear_after_first_probe(make_conflict_response(make_test_info()));
            renamed_retry_sections(f, log);
        }
    }
}

SCENARIO("conflict callback returning nullopt tears the server down", "[service_server][conflict][give-up]")
{
    GIVEN("a service_server with on_conflict returning nullopt")
    {
        service_options opts;
        opts.on_conflict = [](const conflict_info &) -> std::optional<std::string>
        {
            return std::nullopt;
        };
        server_fixture f{make_test_info(), std::move(opts)};

        WHEN("async_start is called and conflict fires")
        {
            f.start_recording();
            f.hear_after_first_probe(make_conflict_response(make_test_info()));
            give_up_sections(f);
        }
    }
}

SCENARIO("update_service_info with a changed name re-probes instead of announce-only",
         "[service_server][update][re-probe]")
{
    GIVEN("a live server")
    {
        server_fixture f;
        f.go_live();
        f.clear_sent();
        renamed_update_sections(f);

        WHEN("update_service_info keeps the names and changes only the port")
        {
            f.update(test_info_on_port(9090));

            THEN("an announcement is sent immediately (no re-probe)")
            {
                REQUIRE_FALSE(f.sent().empty());
                REQUIRE(flags_of(f.sent().back()) == 0x8400);
            }
        }
    }
}
