#include "test_runner.h"
#include "../src/detector.h"

// Helper: create steady-state test data for all 8 features (matching test_detector.cpp createSteadyState)
static TrafficFeatures createSteadyState(double base) {
    return TrafficFeatures(
        base + 100.0,    // packet_rate
        base + 50.0,     // connection_rate
        base + 10.0,     // port_diversity
        base + 5000.0,   // byte_rate
        base + 20.0,     // source_ip_diversity
        base + 5.0,      // repeated_connection_attempts
        base + 500.0,    // avg_packet_size
        base + 3.0       // protocol_distribution
    );
}

// Helper: create DDoS-like spike (packet_rate + connection_rate both very high)
static TrafficFeatures ddosSpike() {
    // Simulated DDoS-like test data: packet_rate + connection_rate spike
    return TrafficFeatures(10000.0, 5000.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
}

// Helper: create port scan-like spike (port_diversity + connection_rate both very high)
static TrafficFeatures portScanSpike() {
    // Simulated port-scan-like test data: port_diversity + connection_rate spike
    return TrafficFeatures(100.0, 50000.0, 10000.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
}

// Helper: create general anomaly (only packet_rate spikes)
static TrafficFeatures generalSpike() {
    // Simulated general anomaly test data: only packet_rate spikes
    // Use much larger spike to ensure it exceeds upper threshold
    // Baseline mean ~100, epsilon=0.001, k=2 -> threshold ~100.002
    return TrafficFeatures(100000.0, 50.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
}

int main() {
    TestRunner runner;

    // =========================================
    // Scenario 1: Normal traffic (from test_detector.cpp)
    // =========================================
    {
        AnomalyDetector detector(2.0);

        // First 30 observations return WARMUP
        for (size_t i = 0; i < 30; i++) {
            PreparedResult result = detector.process(createSteadyState(0), "evt-" + std::to_string(i), std::to_string(i + 1));
            runner.ASSERT_TRUE("p0_normal_warmup", result.status == DetectionStatus::WARMUP);
        }

        // After warmup, normal traffic returns NORMAL
        PreparedResult result = detector.process(createSteadyState(0), "evt-post-warmup", "31");
        runner.ASSERT_TRUE("p0_normal_after_warmup", result.status == DetectionStatus::NORMAL);
    }

    // =========================================
    // Scenario 2: DDoS-like traffic (from test_detector.cpp)
    // =========================================
    {
        AnomalyDetector detector(2.0);

        // Warmup with stable baseline
        for (size_t i = 0; i < 30; i++) {
            PreparedResult result = detector.process(createSteadyState(0), "evt-" + std::to_string(i), std::to_string(i + 1));
            // (warmup - status ignored, just counting)
        }

        // Spike: packet_rate and connection_rate very high, others normal
        PreparedResult ddos_result = detector.process(ddosSpike(), "evt-ddos", "32");
        runner.ASSERT_TRUE("p0_ddos_like_classification", ddos_result.status == DetectionStatus::DDOS_LIKE);
    }

    // =========================================
    // Scenario 3: Port scan-like traffic (from test_detector.cpp)
    // =========================================
    {
        AnomalyDetector detector(2.0);

        // Warmup with stable baseline
        for (size_t i = 0; i < 30; i++) {
            PreparedResult result = detector.process(createSteadyState(0), "evt-" + std::to_string(i), std::to_string(i + 1));
        }

        // Spike: port_diversity and connection_rate very high, packet_rate normal
        PreparedResult port_scan_result = detector.process(portScanSpike(), "evt-port-scan", "33");
        runner.ASSERT_TRUE("p0_port_scan_like_classification", port_scan_result.status == DetectionStatus::PORT_SCAN_LIKE);
    }

    // =========================================
    // Scenario 4: General anomaly (single feature spike) (from test_detector.cpp)
    // =========================================
    {
        AnomalyDetector detector(2.0);

        // Warmup with stable baseline
        for (size_t i = 0; i < 30; i++) {
            PreparedResult result = detector.process(createSteadyState(0), "evt-" + std::to_string(i), std::to_string(i + 1));
        }

        // Spike: only packet_rate very high, others normal
        PreparedResult general_result = detector.process(generalSpike(), "evt-general", "34");
        runner.ASSERT_TRUE("p0_general_anomaly_single_feature", general_result.status == DetectionStatus::GENERAL_ANOMALY);
    }

    // =========================================
    // Scenario 5: Baseline contamination protection (from test_detector.cpp)
    // =========================================
    {
        AnomalyDetector detector(2.0, 30, 15, 0.001);

        // Fill warmup with stable traffic
        for (size_t i = 0; i < 30; i++) {
            PreparedResult result = detector.process(createSteadyState(0), "evt-" + std::to_string(i), std::to_string(i + 1));
        }

        double meanBefore = detector.baselineAt(0).mean();
        size_t warmupBefore = detector.getWarmupCount();

        // Extreme DDoS spike during warmup should be flagged and excluded from baseline
        PreparedResult spike_result = detector.process(ddosSpike(), "evt-spike", "35");
        runner.ASSERT_TRUE("p0_warmup_spike_classified_ddos", spike_result.status == DetectionStatus::DDOS_LIKE);
        runner.ASSERT_NEAR("p0_warmup_spike_excluded_from_mean", meanBefore, detector.baselineAt(0).mean(), 0.001);
        runner.ASSERT_EQ("p0_warmup_spike_does_not_advance_warmup", warmupBefore, detector.getWarmupCount());
    }

    // =========================================
    // Scenario 6: Persistence & SNAPSHOT/RESTORE protocol
    // =========================================
    {
        AnomalyDetector detector1(2.0);
        // Warmup and add some observations
        for (int i = 0; i < 30; i++) {
            PreparedResult result = detector1.process(createSteadyState(0), "evt-" + std::to_string(i), std::to_string(i + 1));
        }

        // Take a snapshot
        std::string snapshot_json = detector1.snapshot();
        runner.ASSERT_TRUE("snapshot_json_not_empty", !snapshot_json.empty());

        // Restore from snapshot
        AnomalyDetector detector2(2.0);
        detector2.restore(snapshot_json);

        // Verify restored detector has same warmup count
        runner.ASSERT_EQ("restored_warmup_count", detector1.getWarmupCount(), detector2.getWarmupCount());
    }

    // =========================================
    // Scenario 7: Feature handling - all 8 features + genuine zeros
    // =========================================
    {
        // Test 7a: Genuine zero optional features (from test_detector.cpp)
        {
            AnomalyDetector detector(2.0, 30, 10, 0.001);

            // First warmup with 30 observations
            for (int i = 0; i < 30; i++) {
                PreparedResult result = detector.process(createSteadyState(0), "evt-" + std::to_string(i), std::to_string(i + 1));
            }

            // Process with genuine zeros - all features present
            TrafficFeatures zero_features(100.0, 50.0, 10.0, 0.0, 0.0, 0.0, 0.0, 0.0);
            PreparedResult prep = detector.process(zero_features, "p0-post-zero-1", "11");
            runner.ASSERT_TRUE("p0_post_zero_genuine_zero_has_stats", prep.has_stats[3]);
            runner.ASSERT_TRUE("p0_post_zero_normal", prep.status == DetectionStatus::NORMAL);
        }
    }

    runner.printResult();
    return runner.result();
}