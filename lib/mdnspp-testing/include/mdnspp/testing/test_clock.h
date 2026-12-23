#ifndef HPP_GUARD_MDNSPP_TESTING_TEST_CLOCK_H
#define HPP_GUARD_MDNSPP_TESTING_TEST_CLOCK_H

#include <chrono>

namespace mdnspp::testing {

struct test_clock
{
    using rep = std::chrono::steady_clock::rep;
    using period = std::chrono::steady_clock::period;
    using duration = std::chrono::steady_clock::duration;
    using time_point = std::chrono::time_point<test_clock, duration>;
    static constexpr bool is_steady = true;

    static time_point now() noexcept { return s_now; }
    static void advance(duration d) noexcept { s_now += d; }
    static void reset() noexcept { s_now = time_point{}; }

    // NOLINTNEXTLINE(bugprone-throwing-static-initialization): the default constructor is constexpr and cannot throw
    static inline time_point s_now{};
};

// test_clock is one process-wide timeline. Declare the scope before the peers it times: they are then built after
// the opening reset and destroyed before the closing one, so no live peer sees the clock move backward.
struct scoped_test_clock
{
    scoped_test_clock() noexcept { test_clock::reset(); }

    ~scoped_test_clock() { test_clock::reset(); }

    scoped_test_clock(const scoped_test_clock &) = delete;

    scoped_test_clock &operator=(const scoped_test_clock &) = delete;

    scoped_test_clock(scoped_test_clock &&) = delete;

    scoped_test_clock &operator=(scoped_test_clock &&) = delete;
};

}

#endif
