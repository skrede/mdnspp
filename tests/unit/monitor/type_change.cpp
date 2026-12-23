#include "ptr_refresh_helpers.h"

#include "support/response_packets.h"

#include <catch2/generators/catch_generators.hpp>
#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::test_support;
using namespace std::chrono_literals;

namespace {

constexpr std::string_view printer_subtype{"_printer._sub._http._tcp.local"};
const std::string web = instance_of("web", http_type);

struct event_log
{
    event_log()
        : found{0}
        , updated{0}
        , lost()
    {
    }

    std::size_t found;
    std::size_t updated;
    std::vector<loss_reason> lost;
};

monitor_options logging(event_log &log)
{
    monitor_options opts = mode_options(monitor_mode::ttl_refresh);
    opts.on_found = [&log](const resolved_service &) { ++log.found; };
    opts.on_updated = [&log](const resolved_service &, update_event, dns_type) { ++log.updated; };
    opts.on_lost = [&log](const resolved_service &, loss_reason reason) { log.lost.push_back(reason); };
    return opts;
}

void learn_under_both(monitor_fixture &f, uint32_t ptr_ttl, uint32_t srv_ttl)
{
    f.inject(response_packet({ptr_record(http_type, web, ptr_ttl), ptr_record(printer_subtype, web, ptr_ttl),
                              srv_record(web, "web.local", 80, srv_ttl), txt_record(web, {}, 4500),
                              a_record("web.local", "10.0.0.7", 4500)}));
}

// The type an instance is held under is not specified, so each case drops either one.
struct type_pair
{
    std::string_view dropped;
    std::string_view kept;
};

const type_pair drop_subtype{printer_subtype, http_type};
const type_pair drop_base{http_type, printer_subtype};

void check_refreshed_under(monitor_fixture &f, const event_log &log, std::string_view kept,
                           test_clock::time_point arrived)
{
    const std::vector<test_clock::time_point> expected{arrived + 80s, arrived + 85s, arrived + 90s, arrived + 95s};
    CHECK(ptr_query_times(f, kept, 88s) == expected);
    CHECK(f.mon.services().size() == 1);
    CHECK(log.found == 1);
    CHECK(log.updated == 0);
    CHECK(log.lost.empty());
}

}

TEST_CASE("type change: unwatching one of two types that name an instance keeps it", "[monitor][type_change]")
{
    const type_pair types = GENERATE(drop_subtype, drop_base);
    event_log log;
    monitor_fixture f{logging(log), exact_options()};
    f.watch_and_start({http_type, printer_subtype});
    const auto arrived = test_clock::now();
    learn_under_both(f, 100, 4500);
    f.run_scheduler_for(10s);

    f.mon.unwatch(types.dropped);
    f.ex.drain_posted();

    check_refreshed_under(f, log, types.kept, arrived);
}

TEST_CASE("type change: a goodbye for one of two types that name an instance keeps it", "[monitor][type_change]")
{
    const type_pair types = GENERATE(drop_subtype, drop_base);
    event_log log;
    monitor_fixture f{logging(log), exact_options()};
    f.watch_and_start({http_type, printer_subtype});
    const auto arrived = test_clock::now();
    learn_under_both(f, 100, 4500);
    f.run_scheduler_for(10s);

    f.inject(response_packet({ptr_record(types.dropped, web, 0)}));

    check_refreshed_under(f, log, types.kept, arrived);
}

TEST_CASE("type change: a dead host is lost once although a second type still names it", "[monitor][type_change]")
{
    event_log log;
    monitor_fixture f{logging(log), exact_options()};
    f.watch_and_start({http_type, printer_subtype});
    learn_under_both(f, 4500, 10);

    f.run_scheduler_for(60s);

    CHECK(log.lost == std::vector<loss_reason>{loss_reason::timeout});
    CHECK(f.mon.services().empty());
}

TEST_CASE("type change: unwatching every type that names an instance loses it", "[monitor][type_change]")
{
    event_log log;
    monitor_fixture f{logging(log), exact_options()};
    f.watch_and_start({http_type, printer_subtype});
    learn_under_both(f, 100, 4500);

    f.mon.unwatch(http_type);
    f.mon.unwatch(printer_subtype);
    f.ex.drain_posted();

    CHECK(log.lost == std::vector<loss_reason>{loss_reason::unwatched});
    CHECK(f.mon.services().empty());
}
