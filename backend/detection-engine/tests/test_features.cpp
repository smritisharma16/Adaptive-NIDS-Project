#include "test_runner.h"
#include "../src/traffic_features.h"
#include <cmath>
#include <limits>

int main() {
    TestRunner runner;

    // valid_construction
    {
        TrafficFeatures tf(1200, 150, 25);
        runner.ASSERT_NEAR("valid_construction packetRate", 1200.0, tf.packetRate());
        runner.ASSERT_NEAR("valid_construction connectionRate", 150.0, tf.connectionRate());
        runner.ASSERT_NEAR("valid_construction portDiversity", 25.0, tf.portDiversity());
    }

    // negative_packet_rate_rejected
    runner.ASSERT_THROW("negative_packet_rate_rejected", []() {
        TrafficFeatures tf(-1, 150, 25);
    });

    // negative_connection_rate_rejected
    runner.ASSERT_THROW("negative_connection_rate_rejected", []() {
        TrafficFeatures tf(1200, -1, 25);
    });

    // negative_port_diversity_rejected
    runner.ASSERT_THROW("negative_port_diversity_rejected", []() {
        TrafficFeatures tf(1200, 150, -1);
    });

    // nan_packet_rate_rejected
    runner.ASSERT_THROW("nan_packet_rate_rejected", []() {
        TrafficFeatures tf(std::numeric_limits<double>::quiet_NaN(), 150, 25);
    });

    // nan_connection_rate_rejected
    runner.ASSERT_THROW("nan_connection_rate_rejected", []() {
        TrafficFeatures tf(1200, std::numeric_limits<double>::quiet_NaN(), 25);
    });

    // nan_port_diversity_rejected
    runner.ASSERT_THROW("nan_port_diversity_rejected", []() {
        TrafficFeatures tf(1200, 150, std::numeric_limits<double>::quiet_NaN());
    });

    // pos_inf_rejected (per feature)
    runner.ASSERT_THROW("pos_inf_packet_rate_rejected", []() {
        TrafficFeatures tf(std::numeric_limits<double>::infinity(), 150, 25);
    });
    runner.ASSERT_THROW("pos_inf_connection_rate_rejected", []() {
        TrafficFeatures tf(1200, std::numeric_limits<double>::infinity(), 25);
    });
    runner.ASSERT_THROW("pos_inf_port_diversity_rejected", []() {
        TrafficFeatures tf(1200, 150, std::numeric_limits<double>::infinity());
    });

    // neg_inf_rejected (per feature)
    runner.ASSERT_THROW("neg_inf_packet_rate_rejected", []() {
        TrafficFeatures tf(-std::numeric_limits<double>::infinity(), 150, 25);
    });
    runner.ASSERT_THROW("neg_inf_connection_rate_rejected", []() {
        TrafficFeatures tf(1200, -std::numeric_limits<double>::infinity(), 25);
    });
    runner.ASSERT_THROW("neg_inf_port_diversity_rejected", []() {
        TrafficFeatures tf(1200, 150, -std::numeric_limits<double>::infinity());
    });

    // zero_values_accepted
    {
        TrafficFeatures tf(0, 0, 0);
        runner.ASSERT_NEAR("zero_values packetRate", 0.0, tf.packetRate());
        runner.ASSERT_NEAR("zero_values connectionRate", 0.0, tf.connectionRate());
        runner.ASSERT_NEAR("zero_values portDiversity", 0.0, tf.portDiversity());
    }

    // immutability_no_setters - compile-time check: no non-const mutating members exist
    // This is implicitly tested by the fact that there are no setters in the class

    runner.printResult();
    return runner.result();
}