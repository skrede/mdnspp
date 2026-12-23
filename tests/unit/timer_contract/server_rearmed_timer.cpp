#include "server/probing_fixture.h"

#include "mdnspp/detail/dns_query.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <optional>

using namespace mdnspp;
using namespace mdnspp::testing;

namespace {

const endpoint rival_host{"192.168.1.99", 5353};

struct probed_server
{
    explicit probed_server(std::optional<std::string> rename)
        : log{}
        , f{make_test_info(), on_conflict_into(log, std::move(rename))}
        , late{}
    {
        f.start();
        f.fire(3);
        late = f.server.timer().expire();
        f.clear_sent();
    }

    bool only_queries_sent()
    {
        for(const auto &packet : f.sent())
        {
            if((flags_of(packet) & 0x8000) != 0)
                return false;
        }
        return true;
    }

    conflict_log log;
    server_fixture f;
    detail::move_only_function<void()> late;
};

std::vector<std::byte> winning_probe()
{
    service_info other = make_test_info();
    other.priority = 255;
    return detail::build_probe_query(other);
}

}

TEST_CASE("a conflict that overtakes the end of probing probes the new name", "[timer][contract][server]")
{
    probed_server probed{"Renamed._http._tcp.local."};
    probed.f.inject(rival_host, make_conflict_response(make_test_info()));
    REQUIRE(probed.log.called);

    probed.late();
    CHECK(probed.f.sent().empty());
    probed.f.fire();

    REQUIRE(probed.f.sent().size() == 1);
    CHECK(probed.only_queries_sent());
}

TEST_CASE("a lost tiebreak that overtakes the end of probing defers", "[timer][contract][server]")
{
    probed_server probed{std::nullopt};
    probed.f.inject(rival_host, winning_probe());
    REQUIRE(probed.log.called);

    probed.late();

    CHECK(probed.f.sent().empty());
    CHECK(probed.f.server.timer().has_pending());
}

TEST_CASE("a renaming update that overtakes the end of probing probes the new name", "[timer][contract][server]")
{
    probed_server probed{std::nullopt};
    service_info renamed = make_test_info();
    renamed.service_name = "Renamed._http._tcp.local.";
    probed.f.server.update_service_info(renamed);
    probed.f.ex.drain_posted();

    probed.late();
    CHECK(probed.f.sent().empty());
    probed.f.fire();

    REQUIRE(probed.f.sent().size() == 1);
    CHECK(probed.only_queries_sent());
}
