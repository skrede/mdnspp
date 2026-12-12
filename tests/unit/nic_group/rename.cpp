#include "rename_support.h"

#include "mdnspp/detail/sibling_records.h"

#include <memory>
#include <cstdint>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

constexpr const char *original = "svc._test._tcp.local.";
constexpr const char *renamed = "svc-1._test._tcp.local.";

void run_until_renamed(group_fixture &f, const announced_names &seen, int32_t senders)
{
    f.advance_until([&] { return announced_names::senders_with(seen.instances, renamed) >= senders; }, 250ms, 40);
}

}

TEST_CASE("nic_group conflict heard on every NIC asks once and renames every per-NIC server", "[nic_group][rename]")
{
    group_fixture f;
    standalone_owner owner{f, original, "alone.local."};
    announced_names seen{f};
    rename_script script;
    server_group grp{f.executor, f.make_grp_opts(), script.servers({"svc"}, "host")};

    grp.start();
    run_until_renamed(f, seen, 2);

    CHECK(script.instance_calls == 1);
    CHECK(announced_names::all_except(seen.instances, original) == name_set{renamed});
    CHECK(announced_names::senders_with(seen.instances, renamed) == 2);
    grp.stop();
}

TEST_CASE("nic_group withdraws the old instance name of every NIC before probing the new one", "[nic_group][rename]")
{
    group_fixture f;
    announced_names seen{f};
    conflict_injector peer{f};
    rename_script script;
    server_group grp{f.executor, f.make_grp_opts(), script.servers({"svc"}, "host")};
    grp.start();
    f.advance_to_live();

    peer.inject(original);
    f.advance(300ms);
    peer.inject(original);
    run_until_renamed(f, seen, 2);

    CHECK(script.instance_calls == 1);
    CHECK(announced_names::senders_with(seen.withdrawn, original) == 2);
    CHECK(announced_names::senders_with(seen.instances, renamed) == 2);
    grp.stop();
}

TEST_CASE("nic_group starts an interface added after a rename with the renamed instance", "[nic_group][rename]")
{
    group_fixture f;
    standalone_owner owner{f, original, "alone.local."};
    announced_names seen{f};
    rename_script script;
    server_group grp{f.executor, f.make_grp_opts(), script.servers({"svc"}, "host")};
    grp.start();
    run_until_renamed(f, seen, 2);

    f.nics->push_back(make_nic(3, "nic3", "10.0.2.1"));
    run_until_renamed(f, seen, 3);

    CHECK(script.instance_calls == 1);
    CHECK(announced_names::all_except(seen.instances, original) == name_set{renamed});
    CHECK(announced_names::senders_with(seen.instances, renamed) == 3);
    grp.stop();
}

TEST_CASE("nic_group instance rename leaves the servers of another element untouched", "[nic_group][rename]")
{
    group_fixture f;
    standalone_owner owner{f, original, "alone.local."};
    announced_names seen{f};
    rename_script script;
    server_group grp{f.executor, f.make_grp_opts(), script.servers({"svc", "other"}, "host")};

    grp.start();
    run_until_renamed(f, seen, 2);
    f.advance_to_live();

    CHECK(script.instance_calls == 1);
    CHECK(announced_names::all_except(seen.instances, original) == name_set{renamed, "other._test._tcp.local."});
    CHECK(announced_names::senders_with(seen.instances, "other._test._tcp.local.") == 2);
    grp.stop();
}

TEST_CASE("nic_group hostname conflict asks once and renames the hostname of every server across elements",
          "[nic_group][rename]")
{
    group_fixture f;
    standalone_owner owner{f, "alone._test._tcp.local.", "grp.local."};
    announced_names seen{f};
    rename_script script;
    server_group grp{f.executor, f.make_grp_opts(), script.servers({"svc-a", "svc-b"}, "grp")};

    grp.start();
    f.advance_until([&] { return announced_names::senders_with(seen.hosts, "grp-1.local.") >= 4; }, 250ms, 40);

    CHECK(script.host_calls == 1);
    CHECK(script.instance_calls == 0);
    CHECK(announced_names::all_except(seen.hosts, "grp.local.") == name_set{"grp-1.local."});
    CHECK(announced_names::senders_with(seen.hosts, "grp-1.local.") == 4);
    grp.stop();
}

TEST_CASE("nic_group server that moved off the old name ignores a later group rename", "[nic_group][rename]")
{
    group_fixture f;
    announced_names seen{f};
    auto registry = std::make_shared<detail::sibling_records>();
    inproc_server server{f.executor, make_service(original), service_options{}, {}, {}, registry, 0};
    server.async_start();
    f.advance_to_live();
    const uint64_t peer = registry->join(0);

    server.update_service_info(make_service("moved._test._tcp.local."));
    registry->settle_rename(peer, conflict_owner::service_instance, dns_name{original},
                            dns_name{"stale._test._tcp.local."});
    f.advance_to_live();

    CHECK(announced_names::all_except(seen.instances, original) == name_set{"moved._test._tcp.local."});
    registry->leave(peer);
}
