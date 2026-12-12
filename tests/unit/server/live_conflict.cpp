#include "probing_fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <cstdint>
#include <utility>
#include <optional>
#include <algorithm>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::testing;

namespace {

const endpoint peer{"192.168.1.99", 5353};

struct counted_rename
{
    uint32_t calls;
    conflict_type type;

    counted_rename()
        : calls(0)
        , type(conflict_type::name_conflict)
    {
    }
};

service_options renaming_counted(counted_rename &seen)
{
    service_options opts;
    opts.on_conflict = [&seen](const conflict_info &info) -> std::optional<std::string>
    {
        ++seen.calls;
        seen.type = info.type;
        return "Renamed._http._tcp.local.";
    };
    return opts;
}

void conflict_from_peer(server_fixture &f)
{
    f.inject(peer, make_conflict_response(make_test_info()));
}

bool is_probe_of(const sent_packet &packet, std::string_view label)
{
    const auto *first = reinterpret_cast<const char *>(packet.data.data());
    const bool mentions = std::string_view{first, packet.data.size()}.find(label) != std::string_view::npos;
    return flags_of(packet) == 0x0000 && mentions;
}

bool announces_original_name(server_fixture &f)
{
    return std::ranges::any_of(f.sent(), [](const sent_packet &packet)
    {
        return contains_record_where<record_srv>(packet.data, [](const record_srv &srv)
        {
            return srv.name == "MyService._http._tcp.local.";
        });
    });
}

}

SCENARIO("Post-probe conflict detection: a response asserting our name with different rdata re-probes",
         "[service_server][conflict][post-probe][rfc6762-9]")
{
    GIVEN("a live server with on_conflict that renames")
    {
        conflict_log log;
        server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
        f.go_live();
        f.clear_sent();

        WHEN("a response claims our service name with a DIFFERENT port")
        {
            conflict_from_peer(f);

            THEN("on_conflict is not called and the next timer sends a probe for the same name")
            {
                REQUIRE_FALSE(log.called);
                f.fire();
                REQUIRE(f.sent().size() == 1);
                REQUIRE(is_probe_of(f.sent().front(), "MyService"));
            }
        }
    }
}

SCENARIO("Post-probe duplicate: a response carrying our records with identical rdata raises no conflict",
         "[service_server][conflict][post-probe][rfc6762-7.4]")
{
    GIVEN("a live server with on_conflict that renames")
    {
        conflict_log log;
        server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
        f.go_live();
        f.clear_sent();

        WHEN("a response carries our records with IDENTICAL rdata")
        {
            f.inject(peer, build_dns_response(make_test_info(), dns_type::srv, service_options{}));

            THEN("no conflict is raised and nothing is probed")
            {
                REQUIRE_FALSE(log.called);
                f.fire();
                REQUIRE(f.sent().empty());
            }
        }
    }
}

TEST_CASE("a live conflict that the re-probe does not confirm keeps the name", "[service_server][conflict][re-probe]")
{
    conflict_log log;
    server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    f.start_recording();
    advance_to_live(f.server);
    conflict_from_peer(f);
    f.clear_sent();

    advance_to_live(f.server);

    CHECK_FALSE(log.called);
    CHECK(f.ready.calls == 1);
    CHECK(announces_original_name(f));
}

TEST_CASE("a conflict during the re-probe asks the callback", "[service_server][conflict][re-probe]")
{
    counted_rename seen;
    server_fixture f{make_test_info(), renaming_counted(seen)};
    f.go_live();
    conflict_from_peer(f);
    REQUIRE(seen.calls == 0);
    f.fire();
    f.clear_sent();

    conflict_from_peer(f);

    CHECK(seen.calls == 1);
    CHECK(seen.type == conflict_type::name_conflict);
    f.fire();
    REQUIRE(f.sent().size() == 2);
    CHECK(flags_of(f.sent().front()) == 0x8400);
    CHECK(is_probe_of(f.sent().back(), "Renamed"));
}

TEST_CASE("a response between the live conflict and the first re-probe probe is ignored",
          "[service_server][conflict][re-probe][rfc6762-8.1]")
{
    counted_rename seen;
    server_fixture f{make_test_info(), renaming_counted(seen)};
    f.go_live();
    conflict_from_peer(f);

    conflict_from_peer(f);

    CHECK(seen.calls == 0);
    f.fire();
    conflict_from_peer(f);
    CHECK(seen.calls == 1);
}

TEST_CASE("repeated live conflicts throttle re-probing", "[service_server][conflict][re-probe][rate-limit]")
{
    server_fixture f;
    f.go_live();
    for(uint32_t i = 0; i < 16; ++i)
    {
        conflict_from_peer(f);
        advance_to_live(f.server);
    }

    conflict_from_peer(f);

    CHECK(f.server.timer().last_duration() >= std::chrono::seconds{5});
}

TEST_CASE("a live conflict without a callback re-probes rather than aborting",
          "[service_server][conflict][re-probe]")
{
    server_fixture f;
    f.start_recording();
    advance_to_live(f.server);

    conflict_from_peer(f);
    advance_to_live(f.server);

    CHECK_FALSE(f.done.fired);
    CHECK(f.ready.calls == 1);
    CHECK_FALSE(f.ready.ec);
    CHECK(flags_of(f.sent().back()) == 0x8400);
}
