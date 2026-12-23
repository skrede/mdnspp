#include "ptr_refresh_helpers.h"

#include "support/response_packets.h"

#include <catch2/generators/catch_generators.hpp>
#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <cstdint>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::test_support;
using namespace std::chrono_literals;

namespace {

constexpr std::string_view ipp_type{"_ipp._tcp.local"};
const std::string printer = instance_of("printer", ipp_type);

monitor_options tracking(loss_log &log, monitor_mode mode)
{
    monitor_options opts = loss_options(log);
    opts.mode = mode;
    return opts;
}

// The PTR is one that another host's browse made the responder multicast.
void ask_by_name_and_learn(monitor_fixture &f, uint32_t srv_ttl)
{
    f.watch_and_start({http_type});
    f.mon.query_service_instance(printer);
    f.ex.drain_posted();
    f.inject(response_packet({ptr_record(ipp_type, printer, 100), srv_record(printer, "printer.local", 631, srv_ttl),
                              txt_record(printer, {}, 4500), a_record("printer.local", "10.0.0.8", 4500)}));
    REQUIRE(f.mon.services().size() == 1);
}

}

TEST_CASE("unwatched ptr expiry: an instance asked for by name outlives the PTR of its unwatched type",
          "[monitor][interest]")
{
    const auto mode = GENERATE(monitor_mode::ttl_refresh, monitor_mode::discover, monitor_mode::observe);
    loss_log log;
    monitor_fixture f{tracking(log, mode), exact_options()};
    ask_by_name_and_learn(f, 4500);

    f.run_scheduler_for(200s);

    CHECK(log.names.empty());
    CHECK(f.mon.services().size() == 1);
    CHECK(ptr_queries_for(f, ipp_type) == 0);
}

TEST_CASE("unwatched ptr expiry: a goodbye for the PTR still ends the instance", "[monitor][interest]")
{
    loss_log log;
    monitor_fixture f{tracking(log, monitor_mode::ttl_refresh), exact_options()};
    ask_by_name_and_learn(f, 4500);

    f.inject(response_packet({ptr_record(ipp_type, printer, 0)}));
    f.run_scheduler_for(5s);

    check_single_loss(log, printer + ".", loss_reason::goodbye);
}

TEST_CASE("unwatched ptr expiry: the instance is lost once its SRV expires as well", "[monitor][interest]")
{
    loss_log log;
    monitor_fixture f{tracking(log, monitor_mode::ttl_refresh), exact_options()};
    ask_by_name_and_learn(f, 150);

    f.run_scheduler_for(149s);
    CHECK(log.names.empty());
    f.run_scheduler_for(20s);

    check_single_loss(log, printer + ".", loss_reason::timeout);
}
