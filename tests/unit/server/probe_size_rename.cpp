#include "probing_fixture.h"
#include "protocol_helpers.h"

#include "mdnspp/detail/response_packet.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <optional>
#include <algorithm>
#include <string_view>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::testing;

namespace {

using error_list = std::vector<std::pair<std::error_code, std::string>>;

const endpoint peer{"192.168.1.99", 5353};
constexpr std::size_t near_ceiling = response_ceiling_payload - 7;
constexpr std::string_view longer_name = "MyService0123456789._http._tcp.local.";
constexpr std::string_view fitting_name = "MyService-2._http._tcp.local.";

service_options logging_errors(service_options opts, error_list &errors)
{
    opts.on_error = [&errors](std::error_code ec, std::string_view context) { errors.emplace_back(ec, context); };
    return opts;
}

bool none_over_ceiling(server_fixture &f)
{
    return std::ranges::none_of(f.sent(), [](const sent_packet &packet)
    {
        return packet.data.size() > response_ceiling_payload;
    });
}

void conflict_while_probing(server_fixture &f)
{
    f.start_recording();
    f.hear_after_first_probe(make_conflict_response(make_test_info()));
}

void conflict_during_reprobe(server_fixture &f)
{
    f.start_recording();
    advance_to_live(f.server);
    REQUIRE(f.ready.calls == 1);
    f.inject(peer, make_conflict_response(make_test_info()));
    f.fire();
    f.inject(peer, make_conflict_response(make_test_info()));
}

}

TEST_CASE("a rename that grows the probe past the ceiling stops the server instead of sending it",
          "[server_probe_size]")
{
    conflict_log log;
    server_fixture f{make_probe_sized_service(near_ceiling), on_conflict_into(log, std::string{longer_name})};
    conflict_while_probing(f);
    REQUIRE(log.called);

    f.fire();

    CHECK(none_over_ceiling(f));
    check_failed_with(f.ready, mdns_error::probe_too_large);
    check_succeeded(f.done);
}

TEST_CASE("a rename that still fits the ceiling keeps probing under the new name", "[server_probe_size]")
{
    conflict_log log;
    server_fixture f{make_probe_sized_service(near_ceiling), on_conflict_into(log, std::string{fitting_name})};
    conflict_while_probing(f);
    REQUIRE(log.called);

    f.fire();

    REQUIRE(f.sent().size() == 1);
    CHECK(f.sent().front().data.size() == near_ceiling + 6);
    CHECK_FALSE(f.ready.fired);
    CHECK_FALSE(f.done.fired);
}

TEST_CASE("a live server whose re-probe grows past the ceiling reports probe_too_large through on_error",
          "[server_probe_size]")
{
    conflict_log log;
    error_list errors;
    server_fixture f{make_probe_sized_service(near_ceiling),
                     logging_errors(on_conflict_into(log, std::string{longer_name}), errors)};
    conflict_during_reprobe(f);
    REQUIRE(log.called);

    f.fire();

    CHECK(none_over_ceiling(f));
    REQUIRE(errors.size() == 1);
    CHECK(errors.front().first == mdns_error::probe_too_large);
    CHECK(errors.front().second == "probe send");
    CHECK(f.ready.calls == 1);
    check_succeeded(f.done);
}

TEST_CASE("a live server whose re-probe ends in a permanent conflict reports nothing through on_error",
          "[server_probe_size]")
{
    conflict_log log;
    error_list errors;
    server_fixture f{make_probe_sized_service(near_ceiling),
                     logging_errors(on_conflict_into(log, std::nullopt), errors)};
    conflict_during_reprobe(f);

    REQUIRE(log.called);
    CHECK(errors.empty());
    CHECK(f.ready.calls == 1);
    check_succeeded(f.done);
}
