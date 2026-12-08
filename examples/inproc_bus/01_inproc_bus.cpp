// Multi-service lifecycle example using inproc_policy and inproc_bus.
//
// Demonstrates server, monitor, and querier working together through the
// in-process bus -- no real network sockets. Useful for understanding
// the mDNS lifecycle without needing a real network interface.
//
// Sequence:
//   1. Server announces an HTTP service and probes/announces.
//   2. Monitor watches _http._tcp.local. and reports found/updated/lost events.
//   3. Querier performs a one-shot PTR query for the service type.
//   4. After the server comes live, the service info is updated (triggers on_updated).
//   5. The server is stopped (sends goodbye, triggers on_lost with goodbye reason).
//   6. The executor is stopped once all work is done.

#include <mdnspp/inproc/inproc_bus.h>
#include <mdnspp/inproc/inproc_timer.h>
#include <mdnspp/inproc/inproc_policy.h>
#include <mdnspp/inproc/inproc_executor.h>

#include <mdnspp/mdns_options.h>
#include <mdnspp/service_info.h>
#include <mdnspp/basic_querier.h>
#include <mdnspp/query_options.h>
#include <mdnspp/socket_options.h>
#include <mdnspp/monitor_options.h>
#include <mdnspp/service_options.h>
#include <mdnspp/basic_service_server.h>
#include <mdnspp/basic_service_monitor.h>

#include <chrono>
#include <string>
#include <vector>
#include <utility>
#include <variant>
#include <iostream>

using namespace std::chrono_literals;

// inproc_policy uses steady_clock and real time. The executor drives its own
// event loop via run(), sleeping 1ms between drain iterations.
using Policy = mdnspp::inproc_policy;

// Alias the concrete types for readability.
using Bus      = mdnspp::inproc::inproc_bus<>;
using Executor = mdnspp::inproc::inproc_executor<>;
using Timer    = mdnspp::inproc::inproc_timer<>;
using Server   = mdnspp::basic_service_server<Policy>;
using Monitor  = mdnspp::basic_service_monitor<Policy>;
using Querier  = mdnspp::basic_querier<Policy>;

namespace {

mdnspp::service_info example_info()
{
    return mdnspp::service_info{
        .service_name = "ExampleApp._http._tcp.local.",
        .service_type = "_http._tcp.local.",
        .hostname     = "example-host.local.",
        .port         = 8080,
        .addresses    = {mdnspp::make_ip_address("127.0.0.1")},
        .txt_records  = {{"version", "1.0"}, {"path", "/api"}},
    };
}

void print_found(const mdnspp::resolved_service &svc)
{
    std::cout << "[monitor] found: " << svc.instance_name.str() << " at " << svc.hostname.str() << ":" << svc.port
              << std::endl;
    if(!svc.ipv4_addresses.empty())
        std::cout << "          ipv4: " << svc.ipv4_addresses.front() << std::endl;
    for(const auto &txt : svc.txt_entries)
        std::cout << "          txt: " << txt.key << "=" << txt.value.value_or("") << std::endl;
}

const char *loss_text(mdnspp::loss_reason reason)
{
    switch(reason)
    {
        case mdnspp::loss_reason::goodbye:   return "goodbye";
        case mdnspp::loss_reason::timeout:   return "timeout";
        case mdnspp::loss_reason::unwatched: return "unwatched";
    }
    return "unknown";
}

// The monitor fires on_found/on_updated/on_lost as the service lifecycle progresses.
mdnspp::monitor_options lifecycle_reporting()
{
    return mdnspp::monitor_options{
        .on_found = print_found,
        .on_updated = [](const mdnspp::resolved_service &svc, mdnspp::update_event ev, mdnspp::dns_type changed_type)
        {
            const char *direction = (ev == mdnspp::update_event::added) ? "added" : "removed";
            std::cout << "[monitor] updated: " << svc.instance_name.str() << " (" << direction << " "
                      << to_string(changed_type) << ")" << std::endl;
        },
        .on_lost = [](const mdnspp::resolved_service &svc, mdnspp::loss_reason reason)
        {
            std::cout << "[monitor] lost: " << svc.instance_name.str() << " (reason: " << loss_text(reason) << ")"
                      << std::endl;
        },
    };
}

mdnspp::service_options query_logging()
{
    return mdnspp::service_options{
        .on_query = [](const mdnspp::endpoint &sender, mdnspp::dns_type qtype, mdnspp::response_mode mode)
        {
            std::cout << "[server] query from " << sender << " type=" << to_string(qtype) << " ("
                      << to_string(mode) << ")" << std::endl;
        },
    };
}

// A one-shot PTR query reports each record as it arrives and completes after the silence timeout.
mdnspp::query_options record_logging()
{
    return mdnspp::query_options{
        .on_record = [](const mdnspp::endpoint &, const mdnspp::mdns_record_variant &rec)
        {
            std::visit([](const auto &r) { std::cout << "[querier] record: " << r.name.str() << std::endl; }, rec);
        },
        .silence_timeout = 3s,
    };
}

// async_start() is non-blocking; the executor drives the event loop.
void start_all(Server &server, Monitor &monitor, Querier &querier)
{
    std::cout << "[main] starting server, monitor, and querier" << std::endl;
    server.async_start([](std::error_code ec)
    {
        if(!ec)
            std::cout << "[server] live (probe+announce complete)" << std::endl;
    });
    monitor.async_start();
    querier.async_query("_http._tcp.local.", mdnspp::dns_type::ptr,
        [](std::error_code ec, const std::vector<mdnspp::mdns_record_variant> &results)
        {
            std::cout << "[querier] done (" << results.size() << " records";
            if(ec) std::cout << ", ec=" << ec.message();
            std::cout << ")" << std::endl;
        });
}

void update_txt(Server &server, mdnspp::service_info updated)
{
    std::cout << "[main] updating service info (version 2.0)" << std::endl;
    updated.txt_records = {{"version", "2.0"}, {"path", "/api/v2"}};
    server.update_service_info(std::move(updated));
}

// The timers run on the same executor as the server, monitor and querier, so no cross-thread synchronization is
// required.
template <typename Action>
void after(Timer &timer, std::chrono::seconds delay, Action action)
{
    timer.expires_after(delay);
    timer.async_wait([action = std::move(action)](std::error_code ec) mutable
    {
        if(!ec)
            action();
    });
}

}

int main()
{
    // All components registered to the same executor share the bus, so every packet sent by one component is
    // visible to all others.
    Bus      bus;
    Executor executor{bus};
    const mdnspp::service_info info = example_info();
    Server  server{executor, info, query_logging()};
    Monitor monitor{executor, lifecycle_reporting()};
    Querier querier{executor, record_logging()};
    monitor.watch("_http._tcp.local.");
    start_all(server, monitor, querier);

    Timer update_timer{executor};
    after(update_timer, 5s, [&] { update_txt(server, info); });
    Timer stop_timer{executor};
    after(stop_timer, 10s, [&] { std::cout << "[main] stopping server (sends goodbye)" << std::endl; server.stop(); });
    Timer exit_timer{executor};
    after(exit_timer, 12s, [&] { std::cout << "[main] shutting down" << std::endl; monitor.stop(); executor.stop(); });

    // Blocks until executor.stop() is called.
    executor.run();
    std::cout << "[main] done" << std::endl;
    return 0;
}
