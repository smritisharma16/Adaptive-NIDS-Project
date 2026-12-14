#include "test_runner.h"
#include "../src/detector.h"
#include <cmath>
#include <limits>

// Helper: create steady-state test data (not real traffic)
static TrafficFeatures createSteadyState(size_t base) {
    return TrafficFeatures(base + 10.0, base + 5.0, base + 2.0);
}

int main() {
    TestRunner runner;

    // constructor_negative_k_throws
    runner.ASSERT_THROW("constructor_negative_k_throws", []() {
        AnomalyDetector detector(-1.0);
    });

    // constructor_nan_k_throws
    runner.ASSERT_THROW("constructor_nan_k_throws", []() {
        AnomalyDetector detector(std::numeric_limits<double>::quiet_NaN());
    });

    // constructor_pos_inf_k_throws
    runner.ASSERT_THROW("constructor_pos_inf_k_throws", []() {
        AnomalyDetector detector(std::numeric_limits<double>::infinity());
    });

    // constructor_neg_inf_k_throws
    runner.ASSERT_THROW("constructor_neg_inf_k_throws", []() {
        AnomalyDetector detector(-std::numeric_limits<double>::infinity());
    });

    // first_30_observations_are_warmup
    {
        AnomalyDetector detector(2.0);
        for (size_t i = 0; i < 30; i++) {
            DetectionStatus status = detector.evaluate(createSteadyState(100));
            runner.ASSERT_TRUE("first_30_observations_are_warmup", status == DetectionStatus::WARMUP);
        }
    }

    // normal_after_warmup_returns_normal
    {
        AnomalyDetector detector(2.0);
        for (size_t i = 0; i < 30; i++) {
            detector.evaluate(createSteadyState(100));  // warmup
        }
        DetectionStatus status = detector.evaluate(createSteadyState(100));
        runner.ASSERT_TRUE("normal_after_warmup_returns_normal", status == DetectionStatus::NORMAL);
    }

    // ddos_like_classification: packet_rate + connection_rate above upper
    {
        AnomalyDetector detector(2.0);
        for (size_t i = 0; i < 30; i++) {
            detector.evaluate(createSteadyState(100));  // warmup with stable baseline
        }
        // Spike: packet_rate and connection_rate very high, port_diversity normal
        TrafficFeatures spike(10000.0, 5000.0, 102.0);
        DetectionStatus status = detector.evaluate(spike);
        runner.ASSERT_TRUE("ddos_like_classification", status == DetectionStatus::DDOS_LIKE);
    }

    // port_scan_like_classification: port_diversity + connection_rate above upper
    {
        AnomalyDetector detector(2.0);
        for (size_t i = 0; i < 30; i++) {
            detector.evaluate(createSteadyState(100));  // warmup
        }
        // Spike: port_diversity and connection_rate very high, packet_rate normal
        TrafficFeatures spike(110.0, 5000.0, 10000.0);
        DetectionStatus status = detector.evaluate(spike);
        runner.ASSERT_TRUE("port_scan_like_classification", status == DetectionStatus::PORT_SCAN_LIKE);
    }

    // general_anomaly_single_feature: only packet_rate above upper
    {
        AnomalyDetector detector(2.0);
        for (size_t i = 0; i < 30; i++) {
            detector.evaluate(createSteadyState(100));  // warmup
        }
        TrafficFeatures spike(10000.0, 105.0, 102.0);
        DetectionStatus status = detector.evaluate(spike);
        runner.ASSERT_TRUE("general_anomaly_single_feature", status == DetectionStatus::GENERAL_ANOMALY);
    }

    // general_anomaly_port_diversity_only: only port_diversity above upper
    {
        AnomalyDetector detector(2.0);
        for (size_t i = 0; i < 30; i++) {
            detector.evaluate(createSteadyState(100));  // warmup
        }
        TrafficFeatures spike(110.0, 105.0, 10000.0);
        DetectionStatus status = detector.evaluate(spike);
        runner.ASSERT_TRUE("general_anomaly_port_diversity_only", status == DetectionStatus::GENERAL_ANOMALY);
    }

    // ddos_takes_priority_over_port_scan: all three above upper
    {
        AnomalyDetector detector(2.0);
        for (size_t i = 0; i < 30; i++) {
            detector.evaluate(createSteadyState(100));  // warmup
        }
        TrafficFeatures spike(10000.0, 5000.0, 10000.0);
        DetectionStatus status = detector.evaluate(spike);
        runner.ASSERT_TRUE("ddos_takes_priority_over_port_scan", status == DetectionStatus::DDOS_LIKE);
    }

    // anomalous_excluded_from_all_three_baselines (pre-full window case)
    {
        AnomalyDetector detector(2.0);
        // Fill warmup with 30 samples
        for (size_t i = 0; i < 30; i++) {
            detector.evaluate(createSteadyState(100));
        }

        // Record baseline sizes before anomaly
        size_t sizeBefore0 = detector.baselinePacketRate().size();
        size_t sizeBefore1 = detector.baselineConnectionRate().size();
        size_t sizeBefore2 = detector.baselinePortDiversity().size();

        // Send anomaly
        TrafficFeatures spike(10000.0, 5000.0, 10000.0);
        detector.evaluate(spike);

        // Verify sizes unchanged
        runner.ASSERT_EQ("anomalous_excluded_size_packet_rate", static_cast<int>(sizeBefore0), static_cast<int>(detector.baselinePacketRate().size()));
        runner.ASSERT_EQ("anomalous_excluded_size_connection_rate", static_cast<int>(sizeBefore1), static_cast<int>(detector.baselineConnectionRate().size()));
        runner.ASSERT_EQ("anomalous_excluded_size_port_diversity", static_cast<int>(sizeBefore2), static_cast<int>(detector.baselinePortDiversity().size()));
    }

    // anomalous_excluded_from_all_three_baselines (post-full window case, mean unchanged)
    {
        AnomalyDetector detector(2.0);
        for (size_t i = 0; i < 30; i++) {
            detector.evaluate(createSteadyState(100));
        }

        double meanBefore0 = detector.baselinePacketRate().mean();
        double meanBefore1 = detector.baselineConnectionRate().mean();
        double meanBefore2 = detector.baselinePortDiversity().mean();

        TrafficFeatures spike(10000.0, 5000.0, 10000.0);
        detector.evaluate(spike);

        runner.ASSERT_NEAR("anomalous_excluded_mean_packet_rate", meanBefore0, detector.baselinePacketRate().mean(), 0.001);
        runner.ASSERT_NEAR("anomalous_excluded_mean_connection_rate", meanBefore1, detector.baselineConnectionRate().mean(), 0.001);
        runner.ASSERT_NEAR("anomalous_excluded_mean_port_diversity", meanBefore2, detector.baselinePortDiversity().mean(), 0.001);
    }

    // normal_observation_added_after_evaluation (post-full window, mean changes)
    // Baseline is full (30 observations); a NORMAL observation enters the window
    // and evicts the oldest, so the mean must change.
    {
        AnomalyDetector detector(2.0);
        // Warmup: 30 constant observations at (100, 90, 80)
        for (size_t i = 0; i < 30; i++) {
            detector.evaluate(TrafficFeatures(100.0, 90.0, 80.0));
        }

        double meanBefore = detector.baselinePacketRate().mean();

        // Send a NORMAL observation (below current means, hence no exceed)
        TrafficFeatures normal(50.0, 50.0, 50.0);
        DetectionStatus status = detector.evaluate(normal);
        runner.ASSERT_TRUE("normal_added_status_is_normal", status == DetectionStatus::NORMAL);

        double meanAfter = detector.baselinePacketRate().mean();
        runner.ASSERT_TRUE("normal_added_changes_mean", meanAfter < meanBefore);
        runner.ASSERT_EQ("normal_added_window_stays_full", 30,
                         static_cast<int>(detector.baselinePacketRate().size()));
    }

    // configurable_warmup_and_epsilon_jitter_suppression
    {
        AnomalyDetector detector(2.0, 20, 10, 0.05);
        for (int i = 0; i < 10; i++) {
            DetectionStatus s = detector.evaluate(TrafficFeatures(100.0, 50.0, 5.0));
            runner.ASSERT_TRUE("custom_warmup_10_returns_warmup", s == DetectionStatus::WARMUP);
        }
        runner.ASSERT_TRUE("custom_warmup_10_is_warmed_up", detector.isWarmedUp());

        // Tiny jitter within k * epsilon = 2.0 * 0.05 = 0.1 must stay NORMAL (not false positive)
        DetectionStatus jitterStatus = detector.evaluate(TrafficFeatures(100.05, 50.05, 5.05));
        runner.ASSERT_TRUE("zero_stddev_epsilon_suppresses_tiny_jitter", jitterStatus == DetectionStatus::NORMAL);
    }

    // warmup_contamination_protection_excludes_extreme_spike
    {
        AnomalyDetector detector(2.0, 30, 15, 0.001);
        for (int i = 0; i < 8; i++) {
            detector.evaluate(TrafficFeatures(100.0, 50.0, 5.0));
        }
        double meanBefore = detector.baselinePacketRate().mean();
        size_t warmupBefore = detector.getWarmupCount();

        // Extreme DDoS spike during warmup should be flagged and excluded from baseline
        DetectionStatus spikeStatus = detector.evaluate(TrafficFeatures(50000.0, 20000.0, 5.0));
        runner.ASSERT_TRUE("warmup_spike_classified_ddos", spikeStatus == DetectionStatus::DDOS_LIKE);
        runner.ASSERT_NEAR("warmup_spike_excluded_from_mean", meanBefore, detector.baselinePacketRate().mean(), 0.001);
        runner.ASSERT_EQ("warmup_spike_does_not_advance_warmup", static_cast<int>(warmupBefore), static_cast<int>(detector.getWarmupCount()));
    }

    // dynamic_configure_changes_sensitivity_and_correlated_features
    {
        AnomalyDetector detector(2.0, 30, 10, 0.001);
        for (int i = 0; i < 10; i++) {
            double offset = (i % 2 == 0) ? 10.0 : -10.0;
            detector.prepare(TrafficFeatures(100.0 + offset, 50.0 + offset * 0.5, 5.0), "cfg-" + std::to_string(i), std::to_string(i + 1));
            detector.commit("cfg-" + std::to_string(i), std::to_string(i + 1));
        }
        // Lower k to 0.5 -> spike triggers DDOS_LIKE with correlated_features populated
        detector.configure(0.5, 10, 10, 0.001);
        PreparedResult prep = detector.prepare(TrafficFeatures(120.0, 60.0, 5.0), "cfg-probe", "11");
        runner.ASSERT_TRUE("configure_sensitivity_detects_ddos", prep.status == DetectionStatus::DDOS_LIKE);
        runner.ASSERT_EQ("prepared_correlated_features_count", 2, static_cast<int>(prep.correlated_features.size()));
        runner.ASSERT_TRUE("prepared_max_z_score_positive", prep.max_z_score > 0.5);
        detector.abort();
    }

    runner.printResult();
    return runner.result();
}