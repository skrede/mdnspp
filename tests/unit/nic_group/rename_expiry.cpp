#include "rename_support.h"

#include "mdnspp/detail/sibling_records.h"

#include <memory>
#include <string>
#include <cstdint>
#include <optional>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

constexpr const char *original = "svc._test._tcp.local.";
constexpr const char *first_rename = "svc-1._test._tcp.local.";
constexpr const char *third_rename = "svc-3._test._tcp.local.";

struct returning_script
{
    returning_script()
        : calls(0)
    {
    }

    std::optional<std::string> answer(const conflict_info &)
    {
        static const char *const answers[]{first_rename, original, third_rename};
        return answers[calls < 3 ? calls++ : 2];
    }

    std::vector<server_peer_options> servers()
    {
        rename_script script;
        auto opts = script.servers({"svc"}, "host");
        opts.front().service.on_conflict = [this](const conflict_info &info) { return answer(info); };
        return opts;
    }

    int32_t calls;
};

void run_until_announced(group_fixture &f, const announced_names &seen, const char *name, int32_t senders = 2)
{
    f.advance_until([&] { return announced_names::senders_with(seen.instances, name) >= senders; }, 250ms, 40);
}

struct grouped_server
{
    explicit grouped_server(group_fixture &fixture)
        : calls(0)
        , f(fixture)
        , registry(std::make_shared<detail::sibling_records>())
        , server{f.executor, make_service(original), counting_options(), {}, {}, registry, 0}
        , peer(registry->join(0))
    {
    }

    ~grouped_server()
    {
        registry->leave(peer);
    }

    service_options counting_options()
    {
        service_options opts;
        opts.on_conflict = [this](const conflict_info &) -> std::optional<std::string>
        {
            ++calls;
            return third_rename;
        };
        return opts;
    }

    void start()
    {
        server.async_start();
        f.advance_to_live();
        registry->publish(peer, make_service(original));
    }

    void rename_group()
    {
        registry->settle_rename(peer, conflict_owner::service_instance, dns_name{original}, dns_name{first_rename});
        registry->publish(peer, make_service(first_rename));
        f.advance_to_live();
    }

    void return_to_original()
    {
        server.update_service_info(make_service(original));
        registry->publish(peer, make_service(original));
        f.advance_to_live();
    }

    int32_t calls;
    group_fixture &f;
    std::shared_ptr<detail::sibling_records> registry;
    inproc_server server;
    uint64_t peer;
};

}

TEST_CASE("nic_group asks on_conflict again for a name it returned to", "[nic_group][rename]")
{
    group_fixture f;
    standalone_owner owner{f, original, "alone.local."};
    announced_names seen{f};
    conflict_injector peer{f};
    returning_script script;
    server_group grp{f.executor, f.make_grp_opts(), script.servers()};
    grp.start();
    run_until_announced(f, seen, first_rename);
    f.advance_to_live();

    peer.inject(first_rename);
    f.advance(300ms);
    peer.inject(first_rename);
    run_until_announced(f, seen, third_rename);

    CHECK(script.calls == 3);
    CHECK(announced_names::senders_with(seen.instances, third_rename) == 2);
    grp.stop();
}

TEST_CASE("nic_group restarted after its interfaces left asks on_conflict again", "[nic_group][rename]")
{
    group_fixture f;
    standalone_owner owner{f, original, "alone.local."};
    announced_names seen{f};
    rename_script script;
    server_group grp{f.executor, f.make_grp_opts(), script.servers({"svc"}, "host")};
    grp.start();
    f.advance_until([&] { return announced_names::senders_with(seen.instances, first_rename) >= 2; }, 250ms, 40);

    grp.stop();
    f.advance(1000ms);
    grp.start();
    f.advance_until([&] { return script.instance_calls >= 2; }, 250ms, 40);
    f.advance_to_live();

    CHECK(script.instance_calls == 2);
    CHECK(announced_names::senders_with(seen.instances, "svc-2._test._tcp.local.") == 2);
    grp.stop();
}

TEST_CASE("a grouped server moved back to a name it was renamed from asks on_conflict again", "[nic_group][rename]")
{
    group_fixture f;
    announced_names seen{f};
    conflict_injector injector{f};
    grouped_server grouped{f};

    grouped.start();
    grouped.rename_group();
    grouped.return_to_original();
    injector.inject(original);
    f.advance(300ms);
    injector.inject(original);
    run_until_announced(f, seen, third_rename, 1);

    CHECK(grouped.calls == 1);
    CHECK(announced_names::senders_with(seen.instances, third_rename) == 1);
}
