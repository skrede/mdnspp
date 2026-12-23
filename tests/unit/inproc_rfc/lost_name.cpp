#include "helpers.h"

#include "support/response_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <algorithm>

using namespace mdnspp;
using namespace mdnspp::test_support;
using namespace std::chrono_literals;

namespace {

const std::string http_type{"_http._tcp.local."};
const std::string printer_subtype{"_printer._sub._http._tcp.local."};
const std::string contested{"Printer._http._tcp.local."};

monitor_options count_lost(int32_t &lost)
{
    monitor_options opts;
    opts.mode = monitor_mode::observe;
    opts.on_lost = [&lost](const resolved_service &service, loss_reason)
    {
        if(service.instance_name == contested)
            ++lost;
    };
    return opts;
}

service_info losing_service()
{
    service_info info = make_service(contested, http_type, "loser.local.", 9100);
    info.subtypes = {"_printer"};
    return info;
}

service_options renaming_with_subtypes()
{
    service_options opts;
    opts.announce_subtypes = true;
    opts.on_conflict = [](const conflict_info &) -> std::optional<std::string> { return "Loser._http._tcp.local."; };
    return opts;
}

// The records of the host that defends the name: its two PTR records are identical to the loser's.
std::vector<std::byte> winner_records()
{
    return response_packet({ptr_record(http_type, contested, 4500), ptr_record(printer_subtype, contested, 4500),
                            srv_record(contested, "winner.local.", 9200, 4500), txt_record(contested, {}, 4500),
                            a_record("winner.local.", "192.168.1.2", 4500)});
}

void check_listed_once(const std::vector<resolved_service> &services, const std::string &name, uint16_t port)
{
    CHECK(std::ranges::count_if(services, [&](const resolved_service &service)
    {
        return service.instance_name == name && service.port == port;
    }) == 1);
}

}

TEST_CASE("a server that loses its name leaves the winner's service listed in every browser",
          "[inproc_rfc][conflict][rfc6762-9]")
{
    for(const std::string &browsed_type : {http_type, printer_subtype})
    {
        inproc_harness h;
        int32_t lost = 0;
        live_server loser{h, losing_service(), renaming_with_subtypes(), fast_response_opts()};
        inproc_monitor browser{h.make_monitor(count_lost(lost))};
        browser.watch(browsed_type);
        browser.async_start();
        h.executor.drain();

        // The first response makes the server probe again, the second one arrives after its first probe.
        inject(h, winner_records());
        h.executor.drain();
        h.advance(300ms);
        inject(h, winner_records());
        h.executor.drain();
        for(int32_t i = 0; i < 100; ++i)
            h.advance(100ms);

        CHECK(lost == 0);
        check_listed_once(browser.services(), contested, 9200);
        check_listed_once(browser.services(), "Loser._http._tcp.local.", 9100);
    }
}
