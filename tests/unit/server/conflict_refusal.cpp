#include "probing_fixture.h"

#include <catch2/generators/catch_generators.hpp>
#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <string>
#include <vector>
#include <cstdint>
#include <utility>
#include <optional>
#include <functional>
#include <string_view>
#include <system_error>

using namespace mdnspp;

namespace {

struct refusal
{
    refusal()
        : calls{0}
        , errors{}
    {
    }

    uint32_t calls;
    std::vector<std::error_code> errors;
};

service_options answering(refusal &seen, std::optional<std::string> answer)
{
    service_options opts;
    opts.on_conflict = [&seen, answer = std::move(answer)](const conflict_info &) -> std::optional<std::string>
    {
        ++seen.calls;
        return answer;
    };
    opts.on_error = [&seen](std::error_code ec, std::string_view)
    {
        seen.errors.push_back(ec);
    };
    return opts;
}

std::string name_over_255_bytes()
{
    std::string name;
    for(int32_t i = 0; i < 5; ++i)
        name += std::string(50, 'a') + ".";
    return name;
}

void check_refused_without_a_probe(server_fixture &f, const refusal &seen)
{
    check_failed_with(f.ready, mdns_error::probe_conflict);
    CHECK(seen.calls == 1);
    REQUIRE(seen.errors.size() == 1);
    CHECK(seen.errors[0] == mdns_error::invalid_name);
    f.fire(5);
    CHECK(f.sent().empty());
}

}

TEST_CASE("an invalid returned name is refused and reported, for either owner",
          "[service_server][conflict][refusal]")
{
    const conflict_owner owner = GENERATE(conflict_owner::service_instance, conflict_owner::hostname);
    const std::string bad = GENERATE(as<std::string>{}, "", ".", std::string(64, 'a') + ".local.",
                                     name_over_255_bytes(), "a..b.local.");
    refusal seen;
    server_fixture f{make_test_info(), answering(seen, bad)};
    f.start(record_into(f.ready));
    f.hear_after_first_probe(conflict_response_on(owner));

    check_refused_without_a_probe(f, seen);
}

TEST_CASE("a callback returning nothing aborts without reporting an error", "[service_server][conflict][refusal]")
{
    const conflict_owner owner = GENERATE(conflict_owner::service_instance, conflict_owner::hostname);
    refusal seen;
    server_fixture f{make_test_info(), answering(seen, std::nullopt)};
    f.start(record_into(f.ready));
    f.hear_after_first_probe(conflict_response_on(owner));

    check_failed_with(f.ready, mdns_error::probe_conflict);
    CHECK(seen.calls == 1);
    CHECK(seen.errors.empty());
}

TEST_CASE("without an on_conflict callback either owner aborts with probe_conflict",
          "[service_server][conflict][refusal]")
{
    const conflict_owner owner = GENERATE(conflict_owner::service_instance, conflict_owner::hostname);
    server_fixture f;
    f.start(record_into(f.ready));
    f.hear_after_first_probe(conflict_response_on(owner));

    check_failed_with(f.ready, mdns_error::probe_conflict);
}

TEST_CASE("a callback that stops the server neither aborts nor probes again", "[service_server][conflict][refusal]")
{
    auto stop_server = std::make_shared<std::function<void()>>();
    refusal seen;
    service_options opts = answering(seen, "Renamed._http._tcp.local.");
    opts.on_conflict = [stop_server](const conflict_info &) -> std::optional<std::string>
    {
        (*stop_server)();
        return "Renamed._http._tcp.local.";
    };
    server_fixture f{make_test_info(), std::move(opts)};
    *stop_server = [&f]
    {
        f.server.stop();
    };
    f.start(record_into(f.ready));
    f.hear_after_first_probe(make_conflict_response(make_test_info()));
    f.ex.drain_posted();
    f.fire(5);

    check_failed_with(f.ready, std::errc::operation_canceled);
    CHECK(f.sent().empty());
}
