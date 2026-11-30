#include "interest.h"

#include "mdnspp/records.h"
#include "mdnspp/resolved_service.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>

namespace {

using namespace mdnspp::test_support;
using namespace interest_support;
using mdnspp::monitor_mode;
using std::chrono::seconds;

void give_up_waiting(monitor_fixture &f)
{
    f.run_scheduler_for(seconds{20});
}

}

TEST_CASE("an unanswered query_service_instance ends silently after its follow-ups", "[resolver_interest_give_up]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::discover, log), fixed_delay_options()};
    start_and_query(f);
    REQUIRE(f.mon.interest_count_for_test() == 1);

    give_up_waiting(f);

    CHECK(log.found == 0);
    CHECK(log.lost.names.empty());
    CHECK(f.mon.interest_count_for_test() == 0);
    CHECK(f.mon.follow_up_count_for_test() == 0);

    f.inject(complete_answer());
    CHECK(log.found == 0);
    CHECK(f.mon.services().empty());
}

TEST_CASE("an interest instance with an SRV but no address keeps its interest after the follow-ups give up",
          "[resolver_interest_give_up]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::discover, log), fixed_delay_options()};
    start_and_query(f);
    f.inject(response_packet({srv_record(instance, host, 8080, 4500), txt_record(instance, {{"k", "v"}}, 4500)}));

    give_up_waiting(f);
    CHECK(log.found == 0);
    CHECK(f.mon.interest_count_for_test() == 1);

    f.inject(response_packet({a_record(host, "192.0.2.5", 4500)}));
    CHECK(log.found == 1);
}

TEST_CASE("a PTR-only instance whose follow-ups gave up fires nothing and stays completable",
          "[resolver_interest_give_up]")
{
    interest_log log;
    monitor_fixture f{logging_options(monitor_mode::discover, log), fixed_delay_options()};
    f.watch_and_start({http});
    auto ptr = ptr_record(http, instance, 4500);
    f.inject(response_packet({ptr}));

    give_up_waiting(f);

    CHECK(log.found == 0);
    CHECK(f.mon.services().empty());
    auto partial = mdnspp::aggregate(std::vector<mdnspp::mdns_record_variant>{ptr});
    REQUIRE(partial.size() == 1);
    CHECK(partial[0].instance_name == "Svc._http._tcp.local.");

    f.inject(response_packet({srv_record(instance, host, 8080, 4500), a_record(host, "192.0.2.5", 4500)}));
    CHECK(log.found == 1);
}
