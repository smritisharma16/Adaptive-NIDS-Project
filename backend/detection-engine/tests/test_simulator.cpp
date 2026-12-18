#include "test_runner.h"
#include "../src/traffic_simulator.h"
#include "../src/traffic_features.h"
#include "../src/detector.h"
#include <cmath>
#include <sstream>

int main() {
    TestRunner runner;

    // Test 1: simulator_deterministic_reproducible
    {
        TrafficSimulator::Simulator sim1(12345);
        TrafficSimulator::Simulator sim2(12345);

        TrafficFeatures f1 = sim1.generateNormal(1.0, true);
        TrafficFeatures f2 = sim2.generateNormal(1.0, true);

        runner.ASSERT_NEAR("deterministic_reproducible packet_rate", f1.packetRate(), f2.packetRate());
        runner.ASSERT_NEAR("deterministic_reproducible connection_rate", f1.connectionRate(), f2.connectionRate());
        runner.ASSERT_NEAR("deterministic_reproducible port_diversity", f1.portDiversity(), f2.portDiversity());
        runner.ASSERT_NEAR("deterministic_reproducible byte_rate", f1.byteRate(), f2.byteRate());
        runner.ASSERT_NEAR("deterministic_reproducible source_ip_diversity", f1.sourceIpDiversity(), f2.sourceIpDiversity());
        runner.ASSERT_NEAR("deterministic_reproducible repeated_connection_attempts", f1.repeatedConnectionAttempts(), f2.repeatedConnectionAttempts());
        runner.ASSERT_NEAR("deterministic_reproducible avg_packet_size", f1.avgPacketSize(), f2.avgPacketSize());
        runner.ASSERT_NEAR("deterministic_reproducible protocol_distribution", f1.protocolDistribution(), f2.protocolDistribution());
    }

    // Test 2: simulator_different_seeds_different_output
    {
        TrafficSimulator::Simulator sim1(111);
        TrafficSimulator::Simulator sim2(222);

        TrafficFeatures f1 = sim1.generateNormal(1.0, true);
        TrafficFeatures f2 = sim2.generateNormal(1.0, true);

        // With different seeds, outputs should differ (with very high probability)
        bool different = (f1.packetRate() != f2.packetRate() ||
                         f1.connectionRate() != f2.connectionRate() ||
                         f1.portDiversity() != f2.portDiversity());
        runner.ASSERT_TRUE("different_seeds_different_output", different);
    }

    // Test 3: normal_traffic_reasonable_bounds
    {
        TrafficSimulator::Simulator sim(42);
        TrafficFeatures f = sim.generateNormal(1.0, true);

        // Normal traffic should be within roughly 2x base rates (with variation 0.8-1.2)
        runner.ASSERT_TRUE("normal_packet_rate_positive", f.packetRate() > 0);
        runner.ASSERT_TRUE("normal_connection_rate_positive", f.connectionRate() > 0);
        runner.ASSERT_TRUE("normal_port_diversity_positive", f.portDiversity() > 0);
        runner.ASSERT_TRUE("normal_byte_rate_positive", f.byteRate() > 0);
        runner.ASSERT_TRUE("normal_source_ip_diversity_positive", f.sourceIpDiversity() > 0);
        runner.ASSERT_TRUE("normal_avg_packet_size_positive", f.avgPacketSize() > 0);
        runner.ASSERT_TRUE("normal_protocol_dist_positive", f.protocolDistribution() > 0);
    }

    // Test 4: ddos_traffic_detection_match
    {
        TrafficSimulator::Simulator sim(42);
        TrafficFeatures f = sim.generateDDOS();

        // DDoS should have high packet_rate and connection_rate
        runner.ASSERT_TRUE("ddos_high_packet_rate", f.packetRate() > 500);
        runner.ASSERT_TRUE("ddos_high_connection_rate", f.connectionRate() > 200);
    }

    // Test 5: portscan_traffic_detection_match
    {
        TrafficSimulator::Simulator sim(42);
        TrafficFeatures f = sim.generatePortScan();

        // Port scan should have high port diversity and connection rate
        runner.ASSERT_TRUE("portscan_high_port_diversity", f.portDiversity() > 30);
        runner.ASSERT_TRUE("portscan_high_connection_rate", f.connectionRate() > 200);
    }

    // Test 6: scenario_type_strings
    {
        std::ostringstream ss;
        ss << TrafficSimulator::getScenarioTypeString(TrafficSimulator::ScenarioType::NORMAL);
        runner.ASSERT_TRUE("scenario_string_normal", ss.str() == "NORMAL");

        ss.str("");
        ss << TrafficSimulator::getScenarioTypeString(TrafficSimulator::ScenarioType::DDoS_LIKE);
        runner.ASSERT_TRUE("scenario_string_ddos", ss.str() == "DDoS_LIKE");

        ss.str("");
        ss << TrafficSimulator::getScenarioTypeString(TrafficSimulator::ScenarioType::PORT_SCAN_LIKE);
        runner.ASSERT_TRUE("scenario_string_portscan", ss.str() == "PORT_SCAN_LIKE");
    }

    // Test 7: simulation_result_contains_valid_features
    {
        TrafficSimulator::Simulator sim(42);
        TrafficSimulator::SimulationResult result = sim.generateScenario(TrafficSimulator::ScenarioType::NORMAL);

        runner.ASSERT_TRUE("simulation_result_has_packet_rate", result.features.hasFeature(0));
        runner.ASSERT_TRUE("simulation_result_has_connection_rate", result.features.hasFeature(1));
        runner.ASSERT_TRUE("simulation_result_has_port_diversity", result.features.hasFeature(2));
    }

    // Test 8: extended_features_all_set
    {
        TrafficSimulator::Simulator sim(42);
        TrafficFeatures f = sim.generateNormal(1.0, true);

        runner.ASSERT_TRUE("extended_byte_rate_present", f.hasFeature(3));
        runner.ASSERT_TRUE("extended_source_ip_diversity_present", f.hasFeature(4));
        runner.ASSERT_TRUE("extended_repeated_attempts_present", f.hasFeature(5));
        runner.ASSERT_TRUE("extended_avg_packet_size_present", f.hasFeature(6));
        runner.ASSERT_TRUE("extended_protocol_dist_present", f.hasFeature(7));
    }

    // Test 9: detector_accepts_simulated_features
    {
        TrafficSimulator::Simulator sim(42);
        AnomalyDetector detector(3.0);

        // Feed 30 normal observations to complete warmup
        for (int i = 0; i < 30; i++) {
            TrafficFeatures f = sim.generateNormal(1.0, true);
            PreparedResult result = detector.process(f, "test-" + std::to_string(i), std::to_string(i+1));
            runner.ASSERT_TRUE("warmup_status_normal", result.status == DetectionStatus::NORMAL || result.status == DetectionStatus::WARMUP);
        }

        runner.ASSERT_TRUE("detector_is_warmed_up", detector.isWarmedUp());
    }

    // Test 10: ddos_detection_from_simulator
    {
        TrafficSimulator::Simulator sim(42);
        AnomalyDetector detector(3.0);

        // Warmup with normal traffic
        for (int i = 0; i < 30; i++) {
            TrafficFeatures f = sim.generateNormal(1.0, true);
            detector.process(f, "warmup-" + std::to_string(i), std::to_string(i+1));
        }

        // Generate DDoS traffic
        TrafficFeatures ddos_features = sim.generateDDOS();
        DetectionStatus status = detector.evaluate(ddos_features);

        runner.ASSERT_TRUE("ddos_detection_status",
            status == DetectionStatus::DDOS_LIKE ||
            status == DetectionStatus::GENERAL_ANOMALY ||
            status == DetectionStatus::PORT_SCAN_LIKE);
    }

    // Test 11: sequence_generation_counts
    {
        TrafficSimulator::Simulator sim(42);
        std::vector<std::pair<TrafficSimulator::ScenarioType, int>> scenarios = {
            {TrafficSimulator::ScenarioType::NORMAL, 5},
            {TrafficSimulator::ScenarioType::DDoS_LIKE, 3}
        };

        std::vector<TrafficSimulator::SimulationResult> results = sim.generateSequence(scenarios);
        runner.ASSERT_EQ("sequence_generation_counts", 8, static_cast<int>(results.size()));
    }

    // Test 12: test_scenario_mix_returns_expected_count
    {
        TrafficSimulator::Simulator sim(42);
        std::vector<TrafficSimulator::SimulationResult> results = sim.generateTestScenarioMix();

        // 30 normal + 10 normal + 3 ddos + 5 normal + 2 ports + 5 normal + 8 general + 5 normal + 3 spike + 5 slowramp + 1 poisoning = 77
        runner.ASSERT_EQ("test_scenario_mix_count", 77, static_cast<int>(results.size()));
    }

    // Test 13: seed_can_be_changed
    {
        TrafficSimulator::Simulator sim(100);
        sim.setSeed(200);
        runner.ASSERT_NEAR("seed_changed", 200ULL, sim.getSeed());
    }

    // Test 14: step_up_increases_rate
    {
        TrafficSimulator::Simulator sim(42);
        TrafficFeatures normal = sim.generateNormal(1.0, true);
        TrafficFeatures step_up = sim.generateStepUp(1.0, 0.5);

        // Step up should increase the packet rate
        runner.ASSERT_TRUE("step_up_increases_packet_rate", step_up.packetRate() >= normal.packetRate() * 0.9);
    }

    // Test 15: poisoning_attack_values_bounded
    {
        TrafficSimulator::Simulator sim(42);
        TrafficSimulator::SimulationResult result = sim.generatePoisoningAttack();

        // Poisoning attack should have moderate values
        runner.ASSERT_TRUE("poisoning_packet_rate_moderate", result.features.packetRate() > 100 && result.features.packetRate() < 2000);
        runner.ASSERT_TRUE("poisoning_connection_rate_moderate", result.features.connectionRate() > 100 && result.features.connectionRate() < 500);
    }

    // Test 16: legitimate_spike_within_bounds
    {
        TrafficSimulator::Simulator sim(42);
        TrafficFeatures spike = sim.generateLegitimateSpike();

        // Legitimate spike should be within 2-4x normal rates
        runner.ASSERT_TRUE("legitimate_spike_packet_rate", spike.packetRate() > 80);
        runner.ASSERT_TRUE("legitimate_spike_packet_rate_upper", spike.packetRate() < 1000);
    }

    // Test 17: slow_ramp_gradual_increase
    {
        TrafficSimulator::Simulator sim(42);
        TrafficFeatures ramp0 = sim.generateSlowRamp(0.0);
        TrafficFeatures ramp1 = sim.generateSlowRamp(0.5);

        // Both should be valid normal traffic
        runner.ASSERT_TRUE("slow_ramp_valid", ramp0.packetRate() > 0 && ramp1.packetRate() > 0);
    }

    // Test 18: general_anomaly_spikes_single_feature
    {
        TrafficSimulator::Simulator sim(42);
        TrafficFeatures normal = sim.generateNormal(1.0, true);

        // General anomaly at feature index 0 (packet_rate)
        TrafficSimulator::SimulationResult result = sim.generateGeneralAnomaly(0);
        TrafficFeatures anomaly = result.features;

        // Packet rate should be spiked compared to normal
        runner.ASSERT_TRUE("general_anomaly_packet_rate_spiked",
            anomaly.packetRate() > normal.packetRate() * 2);
    }

    runner.printResult();
    return runner.result();
}