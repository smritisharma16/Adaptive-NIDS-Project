#include "test_runner.h"
#include "../src/detector.h"

// Test data (synthetic test data, NOT real network traffic)
static TrafficFeatures steadyState(int base) {
    return TrafficFeatures(base + 10.0, base + 5.0, base + 2.0);
}

static TrafficFeatures ddosSpike() {
    // Simulated DDoS-like test data: packet_rate + connection_rate spike
    return TrafficFeatures(50000.0, 20000.0, 102.0);
}

static TrafficFeatures portScanSpike() {
    // Simulated port-scan-like test data: port_diversity + connection_rate spike
    return TrafficFeatures(110.0, 50000.0, 50000.0);
}

static TrafficFeatures generalSpike() {
    // Simulated general anomaly test data: only packet_rate spikes
    return TrafficFeatures(50000.0, 105.0, 102.0);
}

int main() {
    TestRunner runner;

    AnomalyDetector detector(2.0);

    // Phase 1: Warmup - first 30 observations return WARMUP
    for (size_t i = 0; i < 30; i++) {
        DetectionStatus status = detector.evaluate(steadyState(100));
        runner.ASSERT_TRUE("integration_warmup_phase", status == DetectionStatus::WARMUP);
    }

    // Phase 2: Normal traffic returns NORMAL
    DetectionStatus normalStatus = detector.evaluate(steadyState(100));
    runner.ASSERT_TRUE("integration_normal_after_warmup", normalStatus == DetectionStatus::NORMAL);

    // Phase 3: DDoS-like spike
    DetectionStatus ddosStatus = detector.evaluate(ddosSpike());
    runner.ASSERT_TRUE("integration_ddos_like", ddosStatus == DetectionStatus::DDOS_LIKE);

    // Phase 4: Port-scan-like spike
    DetectionStatus portScanStatus = detector.evaluate(portScanSpike());
    runner.ASSERT_TRUE("integration_port_scan_like", portScanStatus == DetectionStatus::PORT_SCAN_LIKE);

    // Phase 5: General anomaly (single feature spike)
    DetectionStatus generalStatus = detector.evaluate(generalSpike());
    runner.ASSERT_TRUE("integration_general_anomaly", generalStatus == DetectionStatus::GENERAL_ANOMALY);

    // Phase 6: Baselines unchanged across all anomalies
    // (Mean values should match what they were before the anomalies)
    double meanBeforePr = detector.baselinePacketRate().mean();
    double meanBeforeCr = detector.baselineConnectionRate().mean();
    double meanBeforePd = detector.baselinePortDiversity().mean();

    // Check that the means are still around the steady-state values (~110, ~105, ~102)
    runner.ASSERT_NEAR("integration_baseline_mean_packet_rate", 110.0, meanBeforePr, 5.0);
    runner.ASSERT_NEAR("integration_baseline_mean_connection_rate", 105.0, meanBeforeCr, 5.0);
    runner.ASSERT_NEAR("integration_baseline_mean_port_diversity", 102.0, meanBeforePd, 5.0);

    // Phase 7: Return to normal after anomalies
    DetectionStatus recoveryStatus = detector.evaluate(steadyState(100));
    runner.ASSERT_TRUE("integration_recovery_normal", recoveryStatus == DetectionStatus::NORMAL);

    runner.printResult();
    return runner.result();
}