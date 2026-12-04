#include "browse.h"

#include "mdnspp/records.h"
#include "mdnspp/callback_types.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <algorithm>
#include <system_error>

namespace {

using namespace mdnspp;
using namespace mdnspp::test_support;
using namespace browse_support;

const char *const flooder = "192.0.2.66";
const char *const newcomer = "192.0.2.7";

query_options counting(std::size_t &reported)
{
    query_options opts;
    opts.on_record = [&reported](const endpoint &, const mdns_record_variant &)
    {
        ++reported;
    };
    return opts;
}

struct discover_rig
{
    discover_rig()
        : reported{0}
        , rig{counting(reported)}
    {
        rig.sd.async_discover(http, [](std::error_code, std::vector<mdns_record_variant>) {});
    }

    std::size_t reported;
    browse_rig rig;
};

std::vector<std::byte> relevant_packet(std::size_t first, std::size_t count)
{
    std::vector<mdns_record_variant> records{ptr_record(http, "I" + std::to_string(first) + "._http._tcp.local", 4500)};
    for(std::size_t i = 1; i < count; ++i)
        records.push_back(a_record("h" + std::to_string(first + i) + ".local", "192.0.2.50", 4500));
    return response_packet(records);
}

void send_records(discover_rig &d, const std::string &sender, std::size_t count)
{
    for(std::size_t at = 0; at < count; at += 50)
        d.rig.inject_from(sender, relevant_packet(at, std::min<std::size_t>(50, count - at)));
}

}

TEST_CASE("async_discover keeps at most 1024 records from one sender", "[resolver_collect_caps]")
{
    discover_rig d;

    send_records(d, flooder, 1500);

    CHECK(d.rig.sd.results().size() == 1024);
    CHECK(d.reported == 1024);
}

TEST_CASE("async_discover keeps at most 4096 records over all senders", "[resolver_collect_caps]")
{
    discover_rig d;
    for(std::size_t sender = 1; sender <= 5; ++sender)
        send_records(d, "192.0.2." + std::to_string(sender), 1000);
    CHECK(d.rig.sd.results().size() == 4096);

    auto restarts = d.rig.sd.timer().cancel_count();
    d.rig.inject_from("192.0.2.6", relevant_packet(0, 10));

    CHECK(d.rig.sd.results().size() == 4096);
    CHECK(d.reported == 4096);
    CHECK(d.rig.sd.timer().cancel_count() == restarts);
}

TEST_CASE("a packet from a sender at its share does not restart the silence wait", "[resolver_collect_caps]")
{
    discover_rig d;
    send_records(d, flooder, 1024);
    auto restarts = d.rig.sd.timer().cancel_count();

    d.rig.inject_from(flooder, relevant_packet(0, 10));

    CHECK(d.rig.sd.results().size() == 1024);
    CHECK(d.rig.sd.timer().cancel_count() == restarts);
}

TEST_CASE("another sender is still collected after one sender reached its share", "[resolver_collect_caps]")
{
    discover_rig d;
    send_records(d, flooder, 1500);
    auto before = d.rig.sd.results().size();

    d.rig.inject_from(newcomer, relevant_packet(0, 10));

    CHECK(d.rig.sd.results().size() == before + 10);
    CHECK(d.reported == before + 10);
}
