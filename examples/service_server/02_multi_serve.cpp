#include <mdnspp/defaults.h>

#include <chrono>
#include <string>
#include <thread>
#include <vector>
#include <cstdint>
#include <utility>
#include <iostream>

// Announce two mDNS services sharing a single context using default_policy.
// Demonstrates that multiple service_servers can coexist on one event loop.
// Auto-stops after 30 seconds.

namespace {

mdnspp::service_info make_info(const std::string &instance, const char *type, uint16_t port,
                               std::vector<mdnspp::service_txt> txt)
{
    return mdnspp::service_info{
        .service_name = instance + "." + type,
        .service_type = type,
        .hostname = "myhost.local.",
        .port = port,
        .addresses = {mdnspp::make_ip_address("192.168.1.69")},
        .txt_records = std::move(txt),
        .subtypes = {},
    };
}

mdnspp::service_options logging_queries(std::string label)
{
    return mdnspp::service_options{
        .on_query = [label = std::move(label)](const mdnspp::endpoint &sender, mdnspp::dns_type qtype,
                                               mdnspp::response_mode mode)
        {
            std::cout << label << sender << " queried qtype=" << to_string(qtype) << " (" << to_string(mode) << ")"
                      << std::endl;
        }
    };
}

}

int main()
{
    mdnspp::context ctx;
    mdnspp::service_server http_srv{ctx, make_info("WebApp", "_http._tcp.local.", 8080, {{"path", "/index.html"}}),
                                    logging_queries("[http] ")};
    mdnspp::service_server ssh_srv{ctx, make_info("MyHost", "_ssh._tcp.local.", 22, {}), logging_queries("[ssh]  ")};

    std::thread shutdown([&ctx]
    {
        std::this_thread::sleep_for(std::chrono::seconds(30));
        ctx.stop();
    });

    std::cout << "Serving HTTP + SSH on shared context (30s then auto-stop)" << std::endl;
    http_srv.async_start();
    ssh_srv.async_start();
    ctx.run();

    shutdown.join();
}
