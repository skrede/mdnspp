#include "probing_fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <cstdint>
#include <optional>

using namespace mdnspp;

namespace {

struct renamer
{
    uint32_t calls;
    std::string current;

    renamer()
        : calls(0)
        , current("MyService._http._tcp.local.")
    {
    }
};

service_options renaming_each_time(renamer &names)
{
    service_options opts;
    opts.on_conflict = [&names](const conflict_info &) -> std::optional<std::string>
    {
        names.current = "Svc-" + std::to_string(++names.calls) + "._http._tcp.local.";
        return names.current;
    };
    return opts;
}

void live_conflict_on(server_fixture &f, const renamer &names)
{
    service_info info = make_test_info();
    info.service_name = names.current;
    f.inject(endpoint{"192.168.1.99", 5353}, make_conflict_response(info));
}

void confirmed_round(server_fixture &f, const renamer &names)
{
    advance_to_live(f.server);
    live_conflict_on(f, names);
    f.fire();
    live_conflict_on(f, names);
}

}

TEST_CASE("a live conflict that the re-probe confirms counts once toward the probe rate limit",
          "[service_server][conflict][re-probe][rate-limit][rfc6762-8.1]")
{
    renamer names;
    server_fixture f{make_test_info(), renaming_each_time(names)};
    f.start();
    for(uint32_t i = 0; i < 8; ++i)
        confirmed_round(f, names);
    advance_to_live(f.server);

    live_conflict_on(f, names);

    CHECK(names.calls == 8);
    CHECK(f.server.timer().last_duration() < std::chrono::seconds{5});
}
