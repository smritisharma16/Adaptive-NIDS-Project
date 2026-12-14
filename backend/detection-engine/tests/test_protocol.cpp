#include "test_runner.h"
#include "../src/detector.h"

// Test data (synthetic test data, NOT real network traffic)
static TrafficFeatures steadyState(int base) {
    return TrafficFeatures(base + 10.0, base + 5.0, base + 2.0);
}

int main() {
    TestRunner runner;

    // Test 1: PREPARE returns WARMUP during warmup without modifying baseline
    {
        AnomalyDetector detector(2.0);
        TrafficFeatures features(100.0, 50.0, 2.0);
        PreparedResult result = detector.prepare(features, "evt-1", "1");

        runner.ASSERT_TRUE("protocol_prepare_warmup_result", result.status == DetectionStatus::WARMUP);
        runner.ASSERT_FALSE("protocol_prepare_no_baseline_change", detector.isWarmedUp());
        runner.ASSERT_TRUE("protocol_prepare_leaves_pending", detector.hasPending()); // PREPARE stores observation as pending for COMMIT/ABORT
    }

    // Test 2: COMMIT after PREPARE applies to baseline
    {
        AnomalyDetector detector(2.0);
        TrafficFeatures features(100.0, 50.0, 2.0);

        detector.prepare(features, "evt-1", "1");
        runner.ASSERT_TRUE("protocol_prepare_has_pending", detector.hasPending());

        DetectionStatus status = detector.commit("evt-1", "1");
        runner.ASSERT_FALSE("protocol_commit_after_prep_cleared", detector.hasPending());
        runner.ASSERT_TRUE("protocol_commit_returns_warmup", status == DetectionStatus::WARMUP);
    }

    // Test 3: ABORT discards pending without modifying baseline
    {
        AnomalyDetector detector(2.0);
        TrafficFeatures features(100.0, 50.0, 2.0);

        detector.prepare(features, "evt-1", "1");
        runner.ASSERT_TRUE("protocol_abort_has_pending_before", detector.hasPending());

        detector.abort();
        runner.ASSERT_FALSE("protocol_abort_clears_pending", detector.hasPending());
        runner.ASSERT_FALSE("protocol_abort_no_baseline_change", detector.isWarmedUp());
    }

    // Test 4: Multiple COMMITs in sequence work correctly
    {
        AnomalyDetector detector(2.0);
        std::string test_id = "evt";

        for (int i = 1; i <= 30; i++) {
            TrafficFeatures features(100.0, 50.0, 2.0);
            std::string seq = std::to_string(i);
            PreparedResult result = detector.prepare(features, test_id + "-" + seq, seq);

            // All should be WARMUP during warmup phase
            if (i < 30) {
                runner.ASSERT_TRUE("protocol_warmup_status", result.status == DetectionStatus::WARMUP);
            }

            detector.commit(test_id + "-" + seq, seq);
        }

        // After 30 commits, should be warmed up
        runner.ASSERT_TRUE("protocol_warmed_up_after_30_commits", detector.isWarmedUp());
    }

    // Test 5: PREPARE rejects while pending exists
    {
        AnomalyDetector detector(2.0);
        TrafficFeatures f1(100.0, 50.0, 2.0);
        TrafficFeatures f2(110.0, 55.0, 2.5);

        detector.prepare(f1, "evt-1", "1");
        bool threw = false;
        try {
            detector.prepare(f2, "evt-2", "2");
        } catch (const std::runtime_error& e) {
            threw = true;
        }
        runner.ASSERT_TRUE("protocol_rejects_during_pending", threw);

        detector.abort(); // cleanup
    }

    // Test 6: COMMIT with wrong event_id fails
    {
        AnomalyDetector detector(2.0);
        TrafficFeatures features(100.0, 50.0, 2.0);

        detector.prepare(features, "evt-1", "1");
        bool threw = false;
        try {
            detector.commit("evt-2", "1"); // wrong event_id
        } catch (const std::runtime_error& e) {
            threw = true;
        }
        runner.ASSERT_TRUE("protocol_rejects_wrong_event_id", threw);

        detector.abort(); // cleanup
    }

    // Test 7: COMMIT with wrong processing_sequence fails
    {
        AnomalyDetector detector(2.0);
        TrafficFeatures features(100.0, 50.0, 2.0);

        detector.prepare(features, "evt-1", "1");
        bool threw = false;
        try {
            detector.commit("evt-1", "2"); // wrong sequence
        } catch (const std::runtime_error& e) {
            threw = true;
        }
        runner.ASSERT_TRUE("protocol_rejects_wrong_sequence", threw);

        detector.abort(); // cleanup
    }

    // Test 8: RECOVERY restores baseline from accepted observations
    {
        AnomalyDetector detector(5.0); // lower k for faster warmup

        // First, build a baseline normally
        for (int i = 0; i < 30; i++) {
            detector.evaluate(steadyState(100));
        }

        // Create recovery observations (all NORMAL - accepted for baseline restoration)
        std::vector<RecoveryObservation> observations;
        for (int i = 0; i < 10; i++) {
            RecoveryObservation obs;
            obs.event_id = "rec-" + std::to_string(i);
            obs.processing_sequence = std::to_string(i);
            obs.packet_rate = 100.0;
            obs.connection_rate = 50.0;
            obs.port_diversity = 2.0;
            obs.detection_status = DetectionStatus::NORMAL;
            observations.push_back(obs);
        }

        size_t loaded = detector.recover(observations);

        runner.ASSERT_EQ("protocol_recovery_loaded_count", 10, static_cast<int>(loaded));
        runner.ASSERT_FALSE("protocol_recovery_no_pending", detector.hasPending());
    }

    // Test 9: RECOVERY rejects anomalies (skips them)
    {
        AnomalyDetector detector(5.0);

        // Create recovery observations with anomaly at end
        std::vector<RecoveryObservation> observations;
        for (int i = 0; i < 5; i++) {
            RecoveryObservation obs;
            obs.event_id = "rec-" + std::to_string(i);
            obs.processing_sequence = std::to_string(i);
            obs.packet_rate = 100.0;
            obs.connection_rate = 50.0;
            obs.port_diversity = 2.0;
            obs.detection_status = DetectionStatus::NORMAL;
            observations.push_back(obs);
        }

        // Add anomaly with DDOS_LIKE status - this should be skipped in baseline
        RecoveryObservation anomaly;
        anomaly.event_id = "anomaly-rec";
        anomaly.processing_sequence = "5";
        anomaly.packet_rate = 50000.0;  // spike
        anomaly.connection_rate = 50000.0;
        anomaly.port_diversity = 102.0;
        anomaly.detection_status = DetectionStatus::DDOS_LIKE;  // Anomalies are not added to baseline
        observations.push_back(anomaly);

        size_t loaded = detector.recover(observations);

        // 5 normal + 1 anomaly (skipped) = 5 loaded
        runner.ASSERT_EQ("protocol_recovery_skipped_anomaly", 5, static_cast<int>(loaded));
    }

    // Test 10: Normal traffic classification after warmup
    {
        AnomalyDetector detector(2.0);

        // Warmup - use steadyState values so the next evaluation returns NORMAL
        for (int i = 0; i < 30; i++) {
            TrafficFeatures features = steadyState(100);
            detector.evaluate(features);
        }

        runner.ASSERT_TRUE("protocol_normal_classification",
            detector.evaluate(steadyState(100)) == DetectionStatus::NORMAL);
    }

    // Test 11: configure() rejects pending state and invalid parameters
    {
        AnomalyDetector detector(2.0, 30, 10, 0.001);
        detector.prepare(TrafficFeatures(100.0, 50.0, 2.0), "evt-p", "1");

        bool threwPending = false;
        try {
            detector.configure(3.0, 20, 10, 0.01);
        } catch (const std::runtime_error&) {
            threwPending = true;
        }
        runner.ASSERT_TRUE("protocol_configure_rejects_when_pending", threwPending);
        detector.abort();

        bool threwZeroWindow = false;
        try {
            detector.configure(3.0, 0, 10, 0.01);
        } catch (const std::invalid_argument&) {
            threwZeroWindow = true;
        }
        runner.ASSERT_TRUE("protocol_configure_rejects_zero_window", threwZeroWindow);

        detector.configure(3.5, 25, 12, 0.02);
        runner.ASSERT_NEAR("protocol_configure_updates_k", 3.5, detector.getSensitivity(), 0.0001);
        runner.ASSERT_EQ("protocol_configure_updates_window", 25, static_cast<int>(detector.getWindowSize()));
        runner.ASSERT_EQ("protocol_configure_updates_warmup", 12, static_cast<int>(detector.getWarmupObservations()));
        runner.ASSERT_NEAR("protocol_configure_updates_epsilon", 0.02, detector.getEpsilon(), 0.0001);
    }

    // Summary
    runner.printResult();
    return runner.result();
}