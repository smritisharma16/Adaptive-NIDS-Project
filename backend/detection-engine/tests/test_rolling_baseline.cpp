#include "test_runner.h"
#include "../src/rolling_baseline.h"
#include <cmath>
#include <limits>

int main() {
    TestRunner runner;

    // constructor_zero_window_throws
    runner.ASSERT_THROW("constructor_zero_window_throws", []() {
        RollingBaseline rb(0);
    });

    // add_observation_negative_throws
    {
        RollingBaseline rb(5);
        runner.ASSERT_THROW("add_observation_negative_throws", [&rb]() {
            rb.addObservation(-1);
        });
    }

    // add_observation_nan_throws
    {
        RollingBaseline rb(5);
        runner.ASSERT_THROW("add_observation_nan_throws", [&rb]() {
            rb.addObservation(std::numeric_limits<double>::quiet_NaN());
        });
    }

    // add_observation_inf_throws (positive infinity)
    {
        RollingBaseline rb(5);
        runner.ASSERT_THROW("add_observation_pos_inf_throws", [&rb]() {
            rb.addObservation(std::numeric_limits<double>::infinity());
        });
    }

    // add_observation_neg_inf_throws
    {
        RollingBaseline rb(5);
        runner.ASSERT_THROW("add_observation_neg_inf_throws", [&rb]() {
            rb.addObservation(-std::numeric_limits<double>::infinity());
        });
    }

    // mean_empty_throws
    {
        RollingBaseline rb(5);
        try {
            rb.mean();
            runner.ASSERT_TRUE("mean_empty_throws", false);
        } catch (const std::runtime_error&) {
            runner.ASSERT_TRUE("mean_empty_throws", true);
        }
    }

    // mean_known_values {2,4,6} -> 4.0
    {
        RollingBaseline rb(10);
        rb.addObservation(2);
        rb.addObservation(4);
        rb.addObservation(6);
        runner.ASSERT_NEAR("mean_known_values", 4.0, rb.mean());
    }

    // stddev_empty_returns_0
    {
        RollingBaseline rb(5);
        runner.ASSERT_NEAR("stddev_empty_returns_0", 0.0, rb.standardDeviation());
    }

    // stddev_one_sample_returns_0
    {
        RollingBaseline rb(5);
        rb.addObservation(5.0);
        runner.ASSERT_NEAR("stddev_one_sample_returns_0", 0.0, rb.standardDeviation());
    }

    // stddev_is_sample_n_minus_1: {2,4,4,4,5,5,7,9} -> 2.13809 (N-1 denominator)
    {
        RollingBaseline rb(20);
        rb.addObservation(2);
        rb.addObservation(4);
        rb.addObservation(4);
        rb.addObservation(4);
        rb.addObservation(5);
        rb.addObservation(5);
        rb.addObservation(7);
        rb.addObservation(9);
        // Sample stddev = sqrt(36.5/7) = sqrt(5.2142857) = 2.283...
        // Wait, let me recompute: mean = 40/8 = 5
        // (2-5)^2 = 9
        // (4-5)^2 = 1 (three times) = 3
        // (5-5)^2 = 0 (two times) = 0
        // (7-5)^2 = 4
        // (9-5)^2 = 16
        // Sum = 9+3+0+4+16 = 32
        // Sample variance = 32/7 = 4.5714...
        // Sample stddev = sqrt(4.5714) = 2.13809
        runner.ASSERT_NEAR("stddev_is_sample_n_minus_1", 2.13809, rb.standardDeviation(), 0.001);
    }

    // window_eviction_order
    {
        RollingBaseline rb(3);
        rb.addObservation(1);
        rb.addObservation(2);
        rb.addObservation(3);
        rb.addObservation(4);  // should evict 1
        // Window now has {2, 3, 4}, mean = 3.0
        runner.ASSERT_EQ("window_eviction_order_size", 3, static_cast<int>(rb.size()));
        runner.ASSERT_NEAR("window_eviction_order_mean", 3.0, rb.mean());
    }

    // isReady_before_and_after_window
    {
        RollingBaseline rb(30);
        for (size_t i = 0; i < 29; i++) {
            rb.addObservation(10.0);
        }
        runner.ASSERT_FALSE("isReady_before_window", rb.isReady());
        rb.addObservation(10.0);
        runner.ASSERT_TRUE("isReady_after_window", rb.isReady());
    }

    // upperThreshold_known_values
    {
        RollingBaseline rb(10);
        for (int i = 1; i <= 5; i++) rb.addObservation(i * 10.0); // 10,20,30,40,50
        // mean = 30, stddev = sqrt((400+100+0+100+400)/4) = sqrt(1000/4) = sqrt(250) = 15.811
        // k=2 -> upper = 30 + 2*15.811 = 61.622
        runner.ASSERT_NEAR("upperThreshold_known_values", 61.622, rb.upperThreshold(2.0), 0.01);
    }

    // lowerThreshold_known_values
    {
        RollingBaseline rb(10);
        for (int i = 1; i <= 5; i++) rb.addObservation(i * 10.0); // 10,20,30,40,50
        // mean = 30, stddev = 15.811
        // k=2 -> lower = 30 - 2*15.811 = -1.622 -> clamped to 0
        runner.ASSERT_NEAR("lowerThreshold_known_values", 0.0, rb.lowerThreshold(2.0), 0.01);
    }

    // lowerThreshold_clamps_at_zero (large k)
    {
        RollingBaseline rb(10);
        rb.addObservation(10);
        rb.addObservation(10);
        // mean = 10, stddev = 0
        // k=100 -> lower = 10 - 100*0 = 10
        runner.ASSERT_NEAR("lowerThreshold_clamps_at_zero_stddev0", 10.0, rb.lowerThreshold(100.0), 0.01);

        // With non-zero stddev
        RollingBaseline rb2(10);
        rb2.addObservation(10);
        rb2.addObservation(20);
        // mean = 15, stddev = 7.071
        // k=100 -> lower = 15 - 707.1 = -692.1 -> clamped to 0
        runner.ASSERT_NEAR("lowerThreshold_clamps_at_zero", 0.0, rb2.lowerThreshold(100.0), 0.01);
    }

    // upperThreshold_negative_k_throws
    {
        RollingBaseline rb(5);
        rb.addObservation(10);
        runner.ASSERT_THROW("upperThreshold_negative_k_throws", [&rb]() {
            rb.upperThreshold(-1.0);
        });
    }

    // upperThreshold_nan_k_throws
    {
        RollingBaseline rb(5);
        rb.addObservation(10);
        runner.ASSERT_THROW("upperThreshold_nan_k_throws", [&rb]() {
            rb.upperThreshold(std::numeric_limits<double>::quiet_NaN());
        });
    }

    // upperThreshold_pos_inf_k_throws
    {
        RollingBaseline rb(5);
        rb.addObservation(10);
        runner.ASSERT_THROW("upperThreshold_pos_inf_k_throws", [&rb]() {
            rb.upperThreshold(std::numeric_limits<double>::infinity());
        });
    }

    // upperThreshold_neg_inf_k_throws
    {
        RollingBaseline rb(5);
        rb.addObservation(10);
        runner.ASSERT_THROW("upperThreshold_neg_inf_k_throws", [&rb]() {
            rb.upperThreshold(-std::numeric_limits<double>::infinity());
        });
    }

    // lowerThreshold_negative_k_throws
    {
        RollingBaseline rb(5);
        rb.addObservation(10);
        runner.ASSERT_THROW("lowerThreshold_negative_k_throws", [&rb]() {
            rb.lowerThreshold(-1.0);
        });
    }

    // lowerThreshold_nan_k_throws
    {
        RollingBaseline rb(5);
        rb.addObservation(10);
        runner.ASSERT_THROW("lowerThreshold_nan_k_throws", [&rb]() {
            rb.lowerThreshold(std::numeric_limits<double>::quiet_NaN());
        });
    }

    // threshold_k_zero_equals_mean
    {
        RollingBaseline rb(5);
        rb.addObservation(10);
        rb.addObservation(20);
        double mean = rb.mean();
        runner.ASSERT_NEAR("upperThreshold_k_zero_equals_mean", mean, rb.upperThreshold(0.0), 0.001);
        runner.ASSERT_NEAR("lowerThreshold_k_zero_equals_mean", mean, rb.lowerThreshold(0.0), 0.001);
    }

    // epsilon_prevents_zero_stddev_false_positives_and_div_zero
    {
        RollingBaseline rb(10);
        for (int i = 0; i < 5; i++) rb.addObservation(100.0);
        runner.ASSERT_NEAR("effectiveStdDev_uses_epsilon_when_stddev_zero", 0.05, rb.effectiveStandardDeviation(0.05), 0.0001);
        runner.ASSERT_NEAR("upperThreshold_with_epsilon", 100.1, rb.upperThreshold(2.0, 0.05), 0.0001);
        runner.ASSERT_NEAR("lowerThreshold_with_epsilon", 99.9, rb.lowerThreshold(2.0, 0.05), 0.0001);
        runner.ASSERT_NEAR("zScore_with_epsilon", 1.0, rb.zScore(100.05, 0.05), 0.0001);
    }

    // setWindowSize_shrinks_keeping_most_recent
    {
        RollingBaseline rb(5);
        for (int i = 1; i <= 5; i++) rb.addObservation(i * 10.0); // 10,20,30,40,50
        rb.setWindowSize(3); // keeps 30,40,50
        runner.ASSERT_EQ("setWindowSize_size", 3, static_cast<int>(rb.size()));
        runner.ASSERT_NEAR("setWindowSize_mean", 40.0, rb.mean(), 0.001);
    }

    runner.printResult();
    return runner.result();
}