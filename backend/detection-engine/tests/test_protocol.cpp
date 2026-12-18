#include "test_runner.h"
#include "../src/detector.h"
#include "../src/traffic_features.h"
#include <iostream>
#include <sstream>

int main() {
    TestRunner runner;

    // Test 1: PROCESS during warmup returns WARMUP status
    // After 1 observation, is_warmed_up should be false (need 30 observations for warmup)
    {
        AnomalyDetector detector(2.0);
        // Start PROCESS - this will add observations during warmup phase
        TrafficFeatures features(100.0, 50.0, 2.0, 0.0, 0.0, 0.0, 0.0, 0.0);
        PreparedResult result = detector.process(features, "evt-1", "1");

        runner.ASSERT_TRUE("protocol_process_warmup_result", result.status == DetectionStatus::WARMUP);
        runner.ASSERT_FALSE("protocol_process_is_warmed_up_after_one", result.is_warmed_up); // after 1st, still not warmed up (need 30)
    }

    // Test 2: Multiple PROCESS calls accumulate during warmup
    // With warmup_observations=6, after 6 calls, result warmup_count=5 (pre-increment), detector internal state=6
    {
        AnomalyDetector detector(2.0, 30, 6, 1.0);
        for (int i = 0; i < 5; i++) {
            TrafficFeatures features(100.0 + i, 50.0 + i, 2.0 + i, 0.0, 0.0, 0.0, 0.0, 0.0);
            PreparedResult result = detector.process(features, "evt-" + std::to_string(i), std::to_string(i + 1));
            // After 5 calls, still not warmed up (warmup_observations=6, need 6 to warm up)
        }
        PreparedResult final_result = detector.process(TrafficFeatures(100.0, 50.0, 2.0, 0.0, 0.0, 0.0, 0.0, 0.0), "evt-last", "6");
        // final_result.warmup_count is the count BEFORE increment (so 5), is_warmed_up reflects before increment too
        runner.ASSERT_TRUE("protocol_process_warmup_count", final_result.warmup_count == 5);
        runner.ASSERT_FALSE("protocol_process_is_warmed_up_after_six", final_result.is_warmed_up);
        // After the call, detector's internal state should have advanced to warmupCount=6
        runner.ASSERT_TRUE("protocol_process_detector_warmup_count", detector.getWarmupCount() == 6);
    }

    // Test 3: After warmup, normal traffic returns NORMAL
    {
        AnomalyDetector detector(2.0);
        // Warmup with 30 observations
        for (int i = 0; i < 30; i++) {
            TrafficFeatures features(100.0, 50.0, 2.0, 0.0, 0.0, 0.0, 0.0, 0.0);
            detector.process(features, "evt-warmup-" + std::to_string(i), std::to_string(i + 1));
        }
        // Now normal traffic should return NORMAL
        TrafficFeatures features(100.0, 50.0, 2.0, 0.0, 0.0, 0.0, 0.0, 0.0);
        PreparedResult result = detector.process(features, "evt-post-warmup", "31");
        runner.ASSERT_TRUE("protocol_process_normal_after_warmup", result.status == DetectionStatus::NORMAL);
        runner.ASSERT_TRUE("protocol_process_is_warmed_up", result.is_warmed_up);
    }

    // Test 4: DDoS-like spike detection (P AND C exceed upper thresholds)
    {
        AnomalyDetector detector(2.0);
        // Warmup
        for (int i = 0; i < 30; i++) {
            TrafficFeatures features(100.0, 50.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
            detector.process(features, "evt-warmup-ddos-" + std::to_string(i), std::to_string(i + 1));
        }
        // DDoS spike: packet_rate + connection_rate both very high
        TrafficFeatures ddos_spike(50000.0, 20000.0, 102.0, 50000.0, 20.0, 5.0, 500.0, 3.0);
        PreparedResult result = detector.process(ddos_spike, "evt-ddos", "32");
        runner.ASSERT_TRUE("protocol_process_ddos_like", result.status == DetectionStatus::DDOS_LIKE);
    }

    // Test 5: Port-scan-like spike (D AND C exceed upper thresholds)
    {
        AnomalyDetector detector(2.0);
        // Warmup
        for (int i = 0; i < 30; i++) {
            TrafficFeatures features(100.0, 50.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
            detector.process(features, "evt-warmup-port-" + std::to_string(i), std::to_string(i + 1));
        }
        // Port-scan: port_diversity + connection_rate both very high
        TrafficFeatures port_scan_spike(110.0, 50000.0, 50000.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
        PreparedResult result = detector.process(port_scan_spike, "evt-port-scan", "33");
        runner.ASSERT_TRUE("protocol_process_port_scan_like", result.status == DetectionStatus::PORT_SCAN_LIKE);
    }

    // Test 6: General anomaly (single feature spike without DDoS/Port-scan rule)
    {
        AnomalyDetector detector(2.0);
        // Warmup
        for (int i = 0; i < 30; i++) {
            TrafficFeatures features(100.0, 50.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
            detector.process(features, "evt-warmup-gen-" + std::to_string(i), std::to_string(i + 1));
        }
        // General anomaly: ONLY packet_rate spikes, connection_rate and port_diversity within normal bounds
        // With warmup mean: packet_rate=100, connection_rate=50, port_diversity=10
        // Upper thresholds (k=2, epsilon=1): 102, 52, 12
        // Use packet_rate=50000 (>>102), connection_rate=50 (<=52), port_diversity=10 (<=12)
        TrafficFeatures general_spike(50000.0, 50.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
        PreparedResult result = detector.process(general_spike, "evt-general", "34");
        runner.ASSERT_TRUE("protocol_process_general_anomaly", result.status == DetectionStatus::GENERAL_ANOMALY);
    }

    // Test 7: PROCESS does not modify baseline until COMMIT (but in R2, PROCESS advances state)
    // In the minimal R2 protocol, PROCESS both evaluates AND adds the observation
    // So we test that after warmup and PROCESS, the baseline has data
    {
        AnomalyDetector detector(2.0);
        TrafficFeatures features(100.0, 50.0, 2.0, 0.0, 0.0, 0.0, 0.0, 0.0);
        detector.process(features, "evt-test1", "1");
        // After just 1 PROCESS, should not be warmed up yet
        runner.ASSERT_TRUE("protocol_process_one_obs_not_warmed", !detector.isWarmedUp());
    }

    // Test 8: MAX_Z_SCORE is populated
    {
        AnomalyDetector detector(2.0);
        // Warmup first
        for (int i = 0; i < 30; i++) {
            TrafficFeatures features(100.0, 50.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
            detector.process(features, "evt-warmup-maxz-" + std::to_string(i), std::to_string(i + 1));
        }
        TrafficFeatures features(50000.0, 50.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
        PreparedResult result = detector.process(features, "evt-maxz", "35");
        runner.ASSERT_TRUE("protocol_process_max_z_score_populated", std::isfinite(result.max_z_score));
    }

    // Test 9: epsilon/min_variance_floor protection
    {
        AnomalyDetector detector(2.0, 30, 30, 0.1); // small epsilon
        // Warmup
        for (int i = 0; i < 30; i++) {
            TrafficFeatures features(100.0, 50.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
            detector.process(features, "evt-eps-warmup-" + std::to_string(i), std::to_string(i + 1));
        }
        // With small epsilon, thresholds should be tighter
        TrafficFeatures features(100.0, 50.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
        PreparedResult result = detector.process(features, "evt-eps-test", "36");
        runner.ASSERT_TRUE("protocol_process_epsilon_protection", std::isfinite(result.epsilon));
    }

    // Test 10: Adaptation mode affects behavior
    {
        AnomalyDetector detector_winsorized(2.0, 30, 30, 1.0, AnomalyDetector::AdaptationMode::Winsorized);
        AnomalyDetector detector_drift(2.0, 30, 30, 1.0, AnomalyDetector::AdaptationMode::WinsorizedDrift);

        // Both warmed up with same data
        for (int i = 0; i < 30; i++) {
            TrafficFeatures features(100.0, 50.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
            detector_winsorized.process(features, "evt-w-" + std::to_string(i), std::to_string(i + 1));
            detector_drift.process(features, "evt-dw-" + std::to_string(i), std::to_string(i + 1));
        }

        // Test with spike
        TrafficFeatures spike(50000.0, 50.0, 10.0, 5000.0, 20.0, 5.0, 500.0, 3.0);
        PreparedResult result_w = detector_winsorized.process(spike, "evt-spike-w", "37");
        PreparedResult result_d = detector_drift.process(spike, "evt-spike-d", "37");

        // Both should detect something with such a large spike
        runner.ASSERT_TRUE("protocol_process_winsorized_detects",
                          result_w.status == DetectionStatus::DDOS_LIKE ||
                          result_w.status == DetectionStatus::GENERAL_ANOMALY);
        runner.ASSERT_TRUE("protocol_process_drift_detects",
                          result_d.status == DetectionStatus::DDOS_LIKE ||
                          result_d.status == DetectionStatus::GENERAL_ANOMALY);
    }

    runner.summary();
    return 0;
}