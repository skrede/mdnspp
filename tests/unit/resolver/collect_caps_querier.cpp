#include "querier/fixture.h"

#include "support/response_packets.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/basic_querier.h"
#include "mdnspp/query_options.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <algorithm>

using namespace mdnspp;
using namespace mdnspp::testing;
using namespace std::chrono_literals;

namespace {

using namespace mdnspp::test_support;

const char *const flooder = "192.0.2.66";
const char *const newcomer = "192.0.2.7";

mdnspp::query_options counting(std::size_t &reported)
{
    mdnspp::query_options opts;
    opts.silence_timeout = 500ms;
    opts.on_record = [&reported](const mdnspp::endpoint &, const mdnspp::mdns_record_variant &)
    {
        ++reported;
    };
    return opts;
}

struct counted_query
{
    counted_query()
        : ex{}
        , reported{0}
        , done{}
        , q{ex, counting(reported)}
    {
        q.async_query("myhost.local.", mdnspp::dns_type::a, record_into(done));
    }

    void send(const std::string &sender, std::size_t count)
    {
        for(std::size_t at = 0; at < count; at += 50)
            send_packet(sender, std::min<std::size_t>(50, count - at));
    }

    void send_packet(const std::string &sender, std::size_t count)
    {
        std::vector<mdnspp::mdns_record_variant> records{a_record("myhost.local", "192.0.2.50", 120)};
        for(std::size_t i = 1; i < count; ++i)
            records.push_back(a_record("other" + std::to_string(i) + ".local", "192.0.2.51", 120));
        q.socket().inject_receive(mdnspp::endpoint{sender, 5353}, response_packet(records));
        ex.drain_posted();
    }

    mock_executor ex;
    std::size_t reported;
    query_outcome done;
    mdnspp::basic_querier<mock_policy> q;
};

}

TEST_CASE("a query keeps at most 1024 records from one sender", "[resolver_collect_caps_querier]")
{
    counted_query c;

    c.send(flooder, 1500);
    c.q.timer().fire();

    CHECK(c.done.results.size() == 1024);
    CHECK(c.reported == 1024);
}

TEST_CASE("a query keeps at most 4096 records over all senders", "[resolver_collect_caps_querier]")
{
    counted_query c;
    for(std::size_t sender = 1; sender <= 5; ++sender)
        c.send("192.0.2." + std::to_string(sender), 1000);
    auto restarts = c.q.timer().cancel_count();

    c.send_packet("192.0.2.6", 10);

    CHECK(c.reported == 4096);
    CHECK(c.q.timer().cancel_count() == restarts);
    c.q.timer().fire();
    CHECK(c.done.results.size() == 4096);
}

TEST_CASE("a packet from a sender at its share does not restart a query's silence wait",
          "[resolver_collect_caps_querier]")
{
    counted_query c;
    c.send(flooder, 1024);
    auto restarts = c.q.timer().cancel_count();

    c.send_packet(flooder, 10);

    CHECK(c.reported == 1024);
    CHECK(c.q.timer().cancel_count() == restarts);
}

TEST_CASE("another sender is still collected by a query after one reached its share", "[resolver_collect_caps_querier]")
{
    counted_query c;
    c.send(flooder, 1500);
    auto before = c.reported;

    c.send_packet(newcomer, 10);

    CHECK(c.reported == before + 10);
}
