#include "test_runner.h"
#include "../src/detector.h"

// Test data (synthetic test data, NOT real network traffic)
static TrafficFeatures steadyState(int base) {
    return TrafficFeatures(
        base + 10.0,    // packet_rate
        base + 5.0,     // connection_rate
        base + 2.0      // port_diversity
    );
}

static TrafficFeatures ddosSpike() {
    // Simulated DDoS-like test data: packet_rate + connection_rate spike
    return TrafficFeatures(50000.0, 20000.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
}

static TrafficFeatures portScanSpike() {
    // Simulated port-scan-like test data: port_diversity + connection_rate spike
    return TrafficFeatures(110.0, 50000.0, 50000.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
}

static TrafficFeatures generalSpike() {
    // Simulated general anomaly test data: only packet_rate spikes
    return TrafficFeatures(50000.0, 105.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
}

int main() {
    TestRunner runner;

    AnomalyDetector detector(2.0);

    // Phase 1: Warmup - first 30 observations return WARMUP
    for (size_t i = 0; i < 30; i++) {
        PreparedResult result = detector.process(steadyState(100), "evt-" + std::to_string(i), std::to_string(i + 1));
        runner.ASSERT_TRUE("integration_warmup_phase",
                          result.status == DetectionStatus::WARMUP);
    }

    // Phase 2: Normal traffic returns NORMAL
    PreparedResult result = detector.process(steadyState(100), "evt-post-warmup", "31");
    runner.ASSERT_TRUE("integration_normal_after_warmup",
                      result.status == DetectionStatus::NORMAL);

    // Phase 3: DDoS-like spike
    TrafficFeatures ddos_spike(50000.0, 20000.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
    PreparedResult ddos_result = detector.process(ddos_spike, "evt-ddos", "32");
    runner.ASSERT_TRUE("integration_ddos_like",
                      ddos_result.status == DetectionStatus::DDOS_LIKE);

    // Phase 4: Port-scan-like spike
    TrafficFeatures port_scan_spike(110.0, 50000.0, 50000.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
    PreparedResult port_scan_result = detector.process(port_scan_spike, "evt-port-scan", "33");
    runner.ASSERT_TRUE("integration_port_scan_like",
                      port_scan_result.status == DetectionStatus::PORT_SCAN_LIKE);

    // Phase 5: General anomaly (single feature spike)
    TrafficFeatures general_spike(50000.0, 105.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
    PreparedResult general_result = detector.process(general_spike, "evt-general", "34");
    runner.ASSERT_TRUE("integration_general_anomaly",
                      general_result.status == DetectionStatus::GENERAL_ANOMALY);

    // Phase 6: Baselines unchanged across all anomalies
    // (Mean values should match what they were before the anomalies)
    double meanBeforePr = detector.baselineAt(0).mean();
    double meanBeforeCr = detector.baselineAt(1).mean();
    double meanBeforePd = detector.baselineAt(2).mean();

    // Check that the means are still around the steady-state values (~110, ~105, ~102)
    runner.ASSERT_NEAR("integration_baseline_mean_packet_rate", 110.0, meanBeforePr, 5.0);
    runner.ASSERT_NEAR("integration_baseline_mean_connection_rate", 105.0, meanBeforeCr, 5.0);
    runner.ASSERT_NEAR("integration_baseline_mean_port_diversity", 102.0, meanBeforePd, 5.0);

    // Phase 7: Return to normal after anomalies
    result = detector.process(steadyState(100), "evt-recovery", "35");
    runner.ASSERT_TRUE("integration_recovery_normal",
                      result.status == DetectionStatus::NORMAL);

    runner.printResult();
    return runner.result();
}