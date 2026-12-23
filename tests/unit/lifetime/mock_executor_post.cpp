#include "mdnspp/testing/mock_policy.h"
#include "mdnspp/testing/mock_executor.h"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <chrono>
#include <thread>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <functional>

using namespace std::chrono_literals;

using mdnspp::testing::mock_executor;
using mdnspp::testing::mock_policy;

namespace {

constexpr std::size_t poster_count = 4;
constexpr uint32_t posts_per_thread = 1000;

using records = std::array<std::vector<uint32_t>, poster_count>;

void post_sequence(mock_executor &ex, records &out, std::size_t poster)
{
    for(uint32_t i = 0; i < posts_per_thread; ++i)
        mock_policy::post(ex, [&out, poster, i] { out[poster].push_back(i); });
}

std::size_t ran_count(const records &out)
{
    std::size_t ran = 0;
    for(const std::vector<uint32_t> &seq : out)
        ran += seq.size();
    return ran;
}

std::size_t drain_until(mock_executor &ex, const records &out, std::size_t total)
{
    const auto deadline = std::chrono::steady_clock::now() + 20s;
    while(ran_count(out) < total && std::chrono::steady_clock::now() < deadline)
    {
        ex.drain_posted();
        std::this_thread::sleep_for(1ms);
    }
    return ran_count(out);
}

}

TEST_CASE("posts from several threads each run once in posting order per thread", "[mock_executor][thread]")
{
    mock_executor ex;
    records out;
    std::vector<std::thread> posters;
    for(std::size_t t = 0; t < poster_count; ++t)
        posters.emplace_back(post_sequence, std::ref(ex), std::ref(out), t);
    const std::size_t ran = drain_until(ex, out, poster_count * posts_per_thread);
    for(std::thread &t : posters)
        t.join();

    REQUIRE(ran == poster_count * posts_per_thread);
    std::vector<uint32_t> expected;
    for(uint32_t i = 0; i < posts_per_thread; ++i)
        expected.push_back(i);
    for(const std::vector<uint32_t> &seq : out)
        CHECK(seq == expected);
}

TEST_CASE("a function posted while draining runs in the same drain", "[mock_executor]")
{
    mock_executor ex;
    std::vector<int> ran;

    mock_policy::post(ex, [&ex, &ran] {
        ran.push_back(1);
        mock_policy::post(ex, [&ran] { ran.push_back(2); });
    });
    ex.drain_posted();

    CHECK(ran == std::vector<int>{1, 2});
}

TEST_CASE("draining an empty executor runs nothing", "[mock_executor]")
{
    mock_executor ex;

    ex.drain_posted();

    CHECK(ex.m_posted.empty());
}

TEST_CASE("destroying an executor with queued functions never runs them", "[mock_executor]")
{
    int ran = 0;
    {
        mock_executor ex;
        mock_policy::post(ex, [&ran] { ++ran; });
    }

    CHECK(ran == 0);
}
