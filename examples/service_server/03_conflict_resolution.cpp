#include <mdnspp/defaults.h>

#include <string>
#include <iostream>
#include <optional>
#include <string_view>
#include <system_error>

// Demonstrates service name conflict resolution using service_options::on_conflict.
// Two servers with the same name are started simultaneously. When they detect each other's probes, the on_conflict callback renames the service and retries.

namespace {

mdnspp::service_info make_info()
{
    return mdnspp::service_info{
        .service_name = "MyApp._http._tcp.local.",
        .service_type = "_http._tcp.local.",
        .hostname = "myhost.local.",
        .port = 8080,
        .address_ipv4 = "192.168.1.69",
        .address_ipv6 = {},
        .txt_records = {{"path", "/spandex.html"}},
        .subtypes = {},
    };
}

std::optional<std::string> rename(const std::string &label, const mdnspp::conflict_info &info)
{
    if(info.attempt >= 3)
        return std::nullopt; // give up: the server tears down and on_done fires

    std::string new_name{info.name};
    auto pos = new_name.find("._http");
    if(pos != std::string::npos)
        new_name.insert(pos, " (" + std::to_string(info.attempt + 1) + ")");

    std::cout << "[" << label << "] Conflict on " << mdnspp::to_string(info.owner) << " \"" << info.name << "\", retrying as \"" << new_name << "\"" << std::endl;
    return new_name;
}

mdnspp::service_options make_opts(const std::string &label)
{
    mdnspp::service_options opts;
    opts.on_conflict = [label](const mdnspp::conflict_info &info)
    {
        return rename(label, info);
    };
    return opts;
}

mdnspp::server_completion_handler on_ready(mdnspp::context &ctx, int &ready_count, const std::string &label)
{
    return [&ctx, &ready_count, label](std::error_code ec)
    {
        if(ec)
            std::cerr << "[" << label << "] Failed: " << ec.message() << std::endl;
        else
            std::cout << "[" << label << "] Service is live" << std::endl;

        if(++ready_count == 2)
            ctx.stop();
    };
}

}

int main()
{
    mdnspp::context ctx;
    mdnspp::socket_options sock_opts;
    sock_opts.multicast_loopback = mdnspp::loopback_mode::enabled;

    mdnspp::service_server srv_a{ctx, make_info(), make_opts("A"), sock_opts};
    mdnspp::service_server srv_b{ctx, make_info(), make_opts("B"), sock_opts};

    int ready_count = 0;
    srv_a.async_start(on_ready(ctx, ready_count, "A"));
    srv_b.async_start(on_ready(ctx, ready_count, "B"));

    ctx.run();
}
