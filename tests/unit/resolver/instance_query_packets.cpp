#include "instance_query.h"

#include "support/response_packets.h"

#include "mdnspp/detail/dns_query_multi.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>

namespace {

using namespace mdnspp::test_support;
using namespace instance_query_support;
using mdnspp::dns_type;

mdnspp::mdns_options small_payload()
{
    mdnspp::mdns_options opts = no_refresh_options();
    opts.max_query_payload = 200;
    return opts;
}

mdnspp::mdns_options delayed_continuations()
{
    mdnspp::mdns_options opts = small_payload();
    opts.response_delay_min = std::chrono::milliseconds{50};
    opts.response_delay_max = std::chrono::milliseconds{50};
    opts.initial_interval = std::chrono::seconds{100};
    opts.tc_continuation_delay = std::chrono::milliseconds{400};
    return opts;
}

std::vector<std::byte> ptr_only_instances(std::size_t count)
{
    std::vector<mdnspp::mdns_record_variant> records;
    for(std::size_t i = 0; i < count; ++i)
        records.push_back(ptr_record(http, "Svc" + std::to_string(i) + "._http._tcp.local", 4500));
    return response_packet(records);
}

std::vector<mdnspp::detail::query_question> three_questions()
{
    return {{instance, dns_type::srv, {}}, {instance, dns_type::txt, {}}, {host, dns_type::a, {}}};
}

std::vector<mdnspp::mdns_record_variant> target_with_twenty_addresses()
{
    std::vector<mdnspp::mdns_record_variant> cached{srv_record(instance, host, 8080, 4500),
                                                    txt_record(instance, {{"k", "v"}}, 4500)};
    for(int32_t i = 1; i <= 20; ++i)
        cached.push_back(a_record(host, "192.0.2." + std::to_string(i), 4500, false));
    return cached;
}

}

TEST_CASE("known answers beyond the payload continue in truncated packets", "[resolver_instance_packets]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::observe), small_payload()};
    f.start();
    f.inject(response_packet(target_with_twenty_addresses()));
    f.socket().clear_sent();

    f.mon.query_service_instance(instance);
    f.ex.drain_posted();

    const auto &sent = f.socket().sent_packets();
    REQUIRE(sent.size() >= 3);
    std::size_t questions = 0;
    std::size_t known = 0;
    for(std::size_t i = 0; i < sent.size(); ++i)
    {
        decoded_query query = decode_query(sent[i].data);
        CHECK(sent[i].data.size() <= 200);
        CHECK(query.truncated == (i + 1 < sent.size()));
        questions += query.questions.size();
        known += query.known.size();
    }
    CHECK(questions == 4);
    CHECK(known == 22);
}

TEST_CASE("questions share a packet while the payload allows and each is asked once", "[resolver_instance_packets]")
{
    auto packets = mdnspp::detail::build_multi_query(three_questions(), 1472);
    REQUIRE(packets.size() == 1);
    CHECK(decode_query(packets[0]).questions.size() == 3);

    packets = mdnspp::detail::build_multi_query(three_questions(), 70);
    REQUIRE(packets.size() == 2);
    decoded_query first = decode_query(packets[0]);
    decoded_query second = decode_query(packets[1]);
    CHECK(first.questions.size() == 2);
    CHECK(second.questions.size() == 1);
    CHECK(asks(first, instance, dns_type::srv));
    CHECK(asks(first, instance, dns_type::txt));
    CHECK(asks(second, host, dns_type::a));
    CHECK_FALSE(first.truncated);
}

TEST_CASE("an empty question list sends nothing and a lone question always gets a packet", "[resolver_instance_packets]")
{
    CHECK(mdnspp::detail::build_multi_query({}, 1472).empty());

    auto packets = mdnspp::detail::build_multi_query(three_questions(), 1);
    REQUIRE(packets.size() == 3);
    for(const auto &packet : packets)
        CHECK(decode_query(packet).questions.size() == 1);
}

TEST_CASE("independent question packets go out together and only a truncated packet waits for its continuation",
          "[resolver_instance_packets]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::discover), delayed_continuations()};
    f.watch_and_start({http});
    f.run_scheduler_for(std::chrono::milliseconds{100});
    f.socket().clear_sent();

    f.inject(ptr_only_instances(8));
    f.run_scheduler_for(std::chrono::milliseconds{300});

    CHECK(f.socket().sent_packets().size() >= 3);
    CHECK(f.mon.tc_chain_count_for_test() == 0);
    for(const auto &packet : f.socket().sent_packets())
        CHECK_FALSE(decode_query(packet.data).truncated);
}

TEST_CASE("a truncated packet's continuation still waits for the continuation delay", "[resolver_instance_packets]")
{
    monitor_fixture f{with_mode(mdnspp::monitor_mode::observe), delayed_continuations()};
    f.start();
    f.inject(response_packet(target_with_twenty_addresses()));
    f.socket().clear_sent();

    f.mon.query_service_instance(instance);
    f.ex.drain_posted();

    CHECK(f.socket().sent_packets().size() == 1);
    CHECK(decode_query(f.socket().sent_packets()[0].data).truncated);
    CHECK(f.mon.tc_chain_count_for_test() == 1);
    f.mon.fire_tc_chains_for_test();
    CHECK(f.socket().sent_packets().size() == 2);
}
