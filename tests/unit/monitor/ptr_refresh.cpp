#include "fixture.h"

#include "mdnspp/detail/record_identity.h"

#include "support/query_packets.h"
#include "support/response_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::test_support;
using namespace std::chrono_literals;

namespace {

constexpr std::string_view service_type{"_http._tcp.local"};
constexpr std::string_view instance_name{"Live._http._tcp.local"};
constexpr std::string_view host_name{"live.local"};

struct lifetimes
{
    uint32_t ptr;
    uint32_t srv;
};

struct event_counts
{
    uint32_t found;
    uint32_t updated;
    uint32_t lost;
};

monitor_options counting_options(monitor_mode mode, event_counts &seen)
{
    monitor_options opts = mode_options(mode);
    opts.on_found = [&seen](const resolved_service &) { ++seen.found; };
    opts.on_updated = [&seen](const resolved_service &, update_event, dns_type) { ++seen.updated; };
    opts.on_lost = [&seen](const resolved_service &, loss_reason) { ++seen.lost; };
    return opts;
}

// Plays a host that answers every question about its instance and leaves out a record the query lists as known.
class responder
{
public:
    responder(monitor_fixture &fixture, lifetimes ttls, bool answering)
        : m_origin(test_clock::now())
        , m_fixture(fixture)
        , m_ttls(ttls)
        , m_answering(answering)
        , m_seen(0)
        , m_ptr_query_offsets()
    {
    }

    void answer_new_queries()
    {
        const auto &sent = m_fixture.socket().sent_packets();
        while(m_seen < sent.size())
            handle(decode_query(sent[m_seen++].data));
    }

    std::vector<mdns_record_variant> records() const
    {
        return {ptr_record(service_type, instance_name, m_ttls.ptr),
                srv_record(instance_name, host_name, 8080, m_ttls.srv), txt_record(instance_name, {}, m_ttls.ptr),
                a_record(host_name, "10.0.0.7", m_ttls.srv)};
    }

    const std::vector<std::chrono::milliseconds> &ptr_query_offsets() const { return m_ptr_query_offsets; }

private:
    test_clock::time_point m_origin;
    monitor_fixture &m_fixture;
    lifetimes m_ttls;
    bool m_answering;
    std::size_t m_seen;
    std::vector<std::chrono::milliseconds> m_ptr_query_offsets;

    void handle(const decoded_query &query)
    {
        if(asks(query, service_type, dns_type::ptr))
            m_ptr_query_offsets.push_back(
                std::chrono::duration_cast<std::chrono::milliseconds>(test_clock::now() - m_origin));
        if(m_answering)
            reply(query);
    }

    void reply(const decoded_query &query)
    {
        std::vector<mdns_record_variant> answers;
        for(const auto &question : query.questions)
            add_answer(answers, query, question);
        if(!answers.empty())
            m_fixture.inject(response_packet(answers));
    }

    void add_answer(std::vector<mdns_record_variant> &answers, const decoded_query &query,
                    const sent_question &question) const
    {
        if(known_of(query, question.name.str(), question.type) > 0)
            return;
        for(const auto &record : records())
        {
            auto key = detail::extract_name_type(record);
            if(key.name == question.name && key.type == question.type)
                answers.push_back(record);
        }
    }
};

void run_for(monitor_fixture &f, responder &host, std::chrono::seconds total)
{
    auto end = test_clock::now() + total;
    for(std::size_t step = 0; step < 200000 && test_clock::now() < end && f.timer().has_pending(); ++step)
    {
        f.fire_after(f.timer().last_duration());
        host.answer_new_queries();
    }
    REQUIRE(test_clock::now() >= end);
}

void check_stays_listed(monitor_mode mode, lifetimes ttls, std::chrono::seconds total)
{
    event_counts seen{};
    monitor_fixture f{counting_options(mode, seen)};
    f.watch_and_start({service_type});
    responder host{f, ttls, true};
    f.inject(response_packet(host.records()));

    run_for(f, host, total);

    CHECK(seen.found == 1);
    CHECK(seen.updated == 0);
    CHECK(seen.lost == 0);
    CHECK(f.mon.services().size() == 1);
    CHECK(host.ptr_query_offsets().size() >= 1);
}

}

TEST_CASE("ptr refresh: ttl_refresh keeps a responding service listed past a PTR lifetime longer than its SRV",
          "[monitor][ttl_refresh]")
{
    check_stays_listed(monitor_mode::ttl_refresh, {4500, 120}, 14000s);
}

TEST_CASE("ptr refresh: ttl_refresh keeps a responding service listed with a short PTR and a long SRV",
          "[monitor][ttl_refresh]")
{
    check_stays_listed(monitor_mode::ttl_refresh, {120, 4500}, 5000s);
}

TEST_CASE("ptr refresh: ttl_refresh keeps a responding service listed when PTR and SRV lifetimes are short",
          "[monitor][ttl_refresh]")
{
    check_stays_listed(monitor_mode::ttl_refresh, {120, 120}, 5000s);
}

TEST_CASE("ptr refresh: discover does not flap when the PTR lifetime is shorter than the query backoff",
          "[monitor][discover]")
{
    check_stays_listed(monitor_mode::discover, {120, 120}, 5000s);
}

TEST_CASE("ptr refresh: discover keeps a responding service listed with a long PTR lifetime", "[monitor][discover]")
{
    check_stays_listed(monitor_mode::discover, {4500, 120}, 14000s);
}

TEST_CASE("ptr refresh: a silent host is asked at each threshold and lost by timeout when its PTR expires",
          "[monitor][ttl_refresh]")
{
    loss_log log;
    mdns_options mdns;
    mdns.refresh_jitter_pct = 0.0;
    monitor_options opts = loss_options(log);
    opts.mode = monitor_mode::ttl_refresh;
    monitor_fixture f{std::move(opts), mdns};
    f.watch_and_start({service_type});
    responder host{f, {100, 4500}, false};
    f.inject(response_packet(host.records()));

    run_for(f, host, 99s);
    CHECK(host.ptr_query_offsets() == std::vector<std::chrono::milliseconds>{80000ms, 85000ms, 90000ms, 95000ms});
    CHECK(log.names.empty());

    run_for(f, host, 2s);
    check_single_loss(log, dns_name{instance_name}.str(), loss_reason::timeout);
}
