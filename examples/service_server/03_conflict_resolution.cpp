#include <mdnspp/defaults.h>
#include <mdnspp/conflict_rename.h>

#include <string>
#include <cstdint>
#include <iostream>
#include <optional>
#include <system_error>

// Two servers claim one instance name with different ports; the one that loses the probe renames through on_conflict.

namespace {

mdnspp::service_info make_info(uint16_t port)
{
    return mdnspp::service_info{
        .service_name = "MyApp._http._tcp.local.",
        .service_type = "_http._tcp.local.",
        .hostname = "myhost.local.",
        .port = port,
        .address_ipv4 = "192.168.1.69",
        .address_ipv6 = {},
        .txt_records = {{"path", "/spandex.html"}},
        .subtypes = {},
    };
}

std::optional<std::string> rename(const std::string &label, const mdnspp::conflict_info &info)
{
    std::cout << "[" << label << "] " << mdnspp::to_string(info.type) << " on " << mdnspp::to_string(info.owner)
              << " \"" << info.name << "\"";

    if(info.type == mdnspp::conflict_type::tiebreak_deferred || info.attempt >= 3)
    {
        std::cout << std::endl;
        return std::nullopt;
    }

    auto renamed = mdnspp::rename_on_conflict(info);
    if(renamed)
        std::cout << ", retrying as \"" << *renamed << "\"";
    std::cout << std::endl;
    return renamed;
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

mdnspp::server_completion_handler on_ready(mdnspp::context &ctx, uint32_t &ready_count, const std::string &label)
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

    mdnspp::service_server srv_a{ctx, make_info(8080), make_opts("A"), sock_opts};
    mdnspp::service_server srv_b{ctx, make_info(8081), make_opts("B"), sock_opts};

    uint32_t ready_count = 0;
    srv_a.async_start(on_ready(ctx, ready_count, "A"));
    srv_b.async_start(on_ready(ctx, ready_count, "B"));

    ctx.run();
}
