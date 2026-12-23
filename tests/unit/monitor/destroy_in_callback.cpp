#include "destroy_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>

using namespace mdnspp::test_support;

namespace {

constexpr const char *type = "_http._tcp.local";
constexpr const char *alpha = "Alpha._http._tcp.local";

std::vector<std::byte> alpha_on_port(uint16_t port)
{
    return response_packet({ptr_record(type, alpha, 4500), srv_record(alpha, "alpha.local", port, 4500),
                            a_record("alpha.local", "192.0.2.10", 4500)});
}

void establish_alpha(destroyable_monitor &h)
{
    h.watch(type);
    h.start();
    h.inject(alpha_on_port(8080));
}

}

TEST_CASE("a found callback that destroys the monitor stops the batch", "[monitor][destroy]")
{
    std::vector<std::string> log;
    destroyable_monitor h;
    h.create(destroying_options(h, log, destroy_on::found, mdnspp::monitor_mode::observe));
    h.watch(type);
    h.start();

    h.inject(two_instances(4500, 4500));

    CHECK(log.size() == 1);
    CHECK(!h.mon);
}

TEST_CASE("an updated callback that destroys the monitor stops the remove-then-add batch", "[monitor][destroy]")
{
    std::vector<std::string> log;
    destroyable_monitor h;
    h.create(destroying_options(h, log, destroy_on::updated, mdnspp::monitor_mode::observe), no_refresh_options());
    establish_alpha(h);
    h.tick_for(seconds{2});
    log.clear();

    h.inject(alpha_on_port(9090), second_sender());

    CHECK(log.size() == 1);
    CHECK(!h.mon);
}

TEST_CASE("an unwatch whose lost callback destroys the monitor returns cleanly", "[monitor][destroy]")
{
    std::vector<std::string> log;
    destroyable_monitor h;
    h.create(destroying_options(h, log, destroy_on::lost, mdnspp::monitor_mode::observe));
    establish_alpha(h);

    h.unwatch(type);

    CHECK(log == std::vector<std::string>{std::string{"found "} + alpha + ".", std::string{"lost "} + alpha + "."});
    CHECK(!h.mon);
}

TEST_CASE("a watch whose found callback destroys the monitor returns cleanly", "[monitor][destroy]")
{
    std::vector<std::string> log;
    destroyable_monitor h;
    h.create(destroying_options(h, log, destroy_on::found, mdnspp::monitor_mode::observe));
    h.start();
    h.inject(alpha_on_port(8080));
    REQUIRE(log.empty());

    h.watch(type);

    CHECK(log == std::vector<std::string>{std::string{"found "} + alpha + "."});
    CHECK(!h.mon);
}

TEST_CASE("a query for an instance whose found callback destroys the monitor returns cleanly",
          "[monitor][destroy]")
{
    std::vector<std::string> log;
    destroyable_monitor h;
    h.create(destroying_options(h, log, destroy_on::found, mdnspp::monitor_mode::observe));
    h.start();
    h.inject(alpha_on_port(8080));
    REQUIRE(log.empty());

    h.mon->query_service_instance(alpha);
    h.ex.drain_posted();

    CHECK(log.size() == 1);
    CHECK(!h.mon);
}
