#include "monitor/fixture.h"

#include "support/permutations.h"
#include "support/response_packets.h"

#include "mdnspp/records.h"
#include "mdnspp/resolved_service.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>

namespace {

using std::chrono::seconds;
using namespace mdnspp::test_support;
using lines = std::vector<std::string>;
using records = std::vector<mdnspp::mdns_record_variant>;

const char *const type = "_http._tcp.local";
const char *const instance = "Move._http._tcp.local";

std::string describe(const mdnspp::resolved_service &svc)
{
    std::string text;
    for(const mdnspp::service_txt &entry : svc.txt_entries)
        text += entry.key + "=" + entry.value.value_or("") + " ";
    for(const std::string &address : svc.ipv4_addresses)
        text += address + " ";
    for(const std::string &address : svc.ipv6_addresses)
        text += address + " ";
    return text;
}

std::string name_of(mdnspp::dns_type rtype)
{
    switch(rtype)
    {
    case mdnspp::dns_type::srv:
        return "srv";
    case mdnspp::dns_type::txt:
        return "txt";
    case mdnspp::dns_type::a:
        return "a";
    case mdnspp::dns_type::aaaa:
        return "aaaa";
    default:
        return "other";
    }
}

mdnspp::monitor_options logging_options(lines &log)
{
    mdnspp::monitor_options opts = mode_options(mdnspp::monitor_mode::observe);
    opts.on_found = [](const mdnspp::resolved_service &) {};
    opts.on_updated = [&log](const mdnspp::resolved_service &svc, mdnspp::update_event ev, mdnspp::dns_type rtype)
    {
        log.push_back(std::string{ev == mdnspp::update_event::added ? "added " : "removed "} + name_of(rtype) + ": " +
                      describe(svc));
    };
    return opts;
}

records base_records(bool with_txt)
{
    records set{ptr_record(type, instance, 4500), srv_record(instance, "move.local", 8080, 4500),
                a_record("move.local", "192.0.2.10", 4500)};
    if(with_txt)
        set.push_back(txt_record(instance, {{"version", "1"}}, 4500));
    return set;
}

lines replaced_by(const records &incoming, bool with_txt = true)
{
    lines log;
    monitor_fixture f{logging_options(log), no_refresh_options()};
    f.watch_and_start({type});
    f.inject(response_packet(base_records(with_txt)));
    f.run_scheduler_for(seconds{2});
    f.inject_from(second_sender(), response_packet(incoming));
    return log;
}

const records full_replacement{txt_record(instance, {{"version", "2"}}, 4500),
                               a_record("move.local", "192.0.2.11", 4500)};

}

TEST_CASE("a replacement removes the superseded TXT and address before adding the new ones", "[resolver_payloads]")
{
    CHECK(replaced_by(full_replacement) ==
          lines{"removed txt: version=1 192.0.2.10 ", "removed a: version=1 192.0.2.10 ",
                "added txt: version=2 192.0.2.11 ", "added a: version=2 192.0.2.11 "});
}

TEST_CASE("the replacement log is the same in every order of its records", "[resolver_payloads]")
{
    records set = full_replacement;
    set.push_back(aaaa_record("move.local", "2001:db8::1", 4500));
    const lines expected{"removed txt: version=1 192.0.2.10 ", "removed a: version=1 192.0.2.10 ",
                         "added txt: version=2 192.0.2.11 2001:db8::1 ", "added a: version=2 192.0.2.11 2001:db8::1 ",
                         "added aaaa: version=2 192.0.2.11 2001:db8::1 "};

    std::size_t orders = 0;
    for_each_order(set, [&](const records &order) {
        CHECK(replaced_by(order) == expected);
        ++orders;
    });
    CHECK(orders == 6);
}

TEST_CASE("a TXT that gains a key is reported removed then added", "[resolver_payloads]")
{
    CHECK(replaced_by({txt_record(instance, {{"version", "1"}, {"path", "/"}}, 4500)}) ==
          lines{"removed txt: version=1 192.0.2.10 ", "added txt: version=1 path=/ 192.0.2.10 "});
}

TEST_CASE("a TXT appearing where there was none is only added", "[resolver_payloads]")
{
    CHECK(replaced_by({txt_record(instance, {{"version", "1"}}, 4500)}, false) ==
          lines{"added txt: version=1 192.0.2.10 "});
}
