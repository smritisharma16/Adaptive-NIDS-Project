#ifndef TRAFFIC_SIMULATOR_H
#define TRAFFIC_SIMULATOR_H

#include "../src/traffic_features.h"
#include <cstdint>
#include <vector>
#include <string>
#include <cmath>
#include <algorithm>
#include <random>
#include <map>

namespace TrafficSimulator {

// Traffic scenario types
enum class ScenarioType {
    NORMAL,
    NORMAL_STEP_UP,
    NORMAL_SLOW_RAMP,
    DDoS_LIKE,
    PORT_SCAN_LIKE,
    GENERAL_ANOMALY,
    ATTACK_POISONING,
    LEGITIMATE_SPIKE
};

// Result from simulating one time window
struct SimulationResult {
    TrafficFeatures features;
    ScenarioType scenario;
    std::string description;
    double timestamp_seconds;
};

// Helper function to get scenario type as string
inline const char* getScenarioTypeString(ScenarioType type) {
    switch (type) {
        case ScenarioType::NORMAL: return "NORMAL";
        case ScenarioType::NORMAL_STEP_UP: return "NORMAL_STEP_UP";
        case ScenarioType::NORMAL_SLOW_RAMP: return "NORMAL_SLOW_RAMP";
        case ScenarioType::DDoS_LIKE: return "DDoS_LIKE";
        case ScenarioType::PORT_SCAN_LIKE: return "PORT_SCAN_LIKE";
        case ScenarioType::GENERAL_ANOMALY: return "GENERAL_ANOMALY";
        case ScenarioType::ATTACK_POISONING: return "ATTACK_POISONING";
        case ScenarioType::LEGITIMATE_SPIKE: return "LEGITIMATE_SPIKE";
        default: return "UNKNOWN";
    }
}

// Main simulator class with deterministic seeded random generation
class Simulator {
private:
    mutable std::mt19937 rng_;
    uint64_t seed_;

    // Base rates for normal traffic (per second)
    static constexpr double BASE_PACKET_RATE = 100.0;      // packets/sec
    static constexpr double BASE_CONNECTION_RATE = 50.0;    // connections/sec
    static constexpr double BASE_PORT_DIVERSITY = 10.0;     // unique ports
    static constexpr double BASE_BYTE_RATE = 5000.0;        // bytes/sec
    static constexpr double BASE_SOURCE_IP_DIVERSITY = 20.0; // unique source IPs
    static constexpr double BASE_REPEATED_ATTEMPTS = 5.0;   // repeated conn attempts
    static constexpr double BASE_AVG_PACKET_SIZE = 500.0;     // avg bytes per packet
    static constexpr double BASE_PROTOCOL_DIST = 3.0;       // protocol types

    // Helper for bounded random values
    double boundedNormal(double base, double multiplier, double min_val, double max_val) const {
        std::uniform_real_distribution<double> dist(0.5, 1.5);
        double factor = dist(rng_);
        double val = base * factor * multiplier;
        return std::min(max_val, std::max(min_val, val));
    }

public:
    explicit Simulator(uint64_t seed = 42) : seed_(seed) {
        rng_.seed(static_cast<uint32_t>(seed));
    }

    void setSeed(uint64_t seed) {
        seed_ = seed;
        rng_.seed(static_cast<uint32_t>(seed));
    }

    uint64_t getSeed() const { return seed_; }

    // Generate normal traffic with optional rate multiplier
    TrafficFeatures generateNormal(double rate_multiplier = 1.0,
                                   bool extended_features = true) const {
        std::uniform_real_distribution<double> variation(0.8, 1.2);

        double packet_rate = BASE_PACKET_RATE * rate_multiplier * variation(rng_);
        double connection_rate = BASE_CONNECTION_RATE * rate_multiplier * variation(rng_);
        double port_diversity = BASE_PORT_DIVERSITY * rate_multiplier * variation(rng_);

        double byte_rate = 0;
        double source_ip_diversity = 0;
        double repeated_attempts = 0;
        double avg_packet_size = 0;
        double protocol_dist = 0;

        if (extended_features) {
            byte_rate = BASE_BYTE_RATE * rate_multiplier * variation(rng_);
            source_ip_diversity = BASE_SOURCE_IP_DIVERSITY * rate_multiplier * variation(rng_);
            repeated_attempts = BASE_REPEATED_ATTEMPTS * rate_multiplier * variation(rng_);
            avg_packet_size = BASE_AVG_PACKET_SIZE * rate_multiplier * variation(rng_);
            protocol_dist = BASE_PROTOCOL_DIST * rate_multiplier * variation(rng_);
        }

        return TrafficFeatures(packet_rate, connection_rate, port_diversity,
                              byte_rate, source_ip_diversity, repeated_attempts,
                              avg_packet_size, protocol_dist);
    }

    // Generate DDoS-like traffic: high packet_rate AND high connection_rate
    TrafficFeatures generateDDOS() const {
        // DDoS: massive packet rate and connection rate spike
        std::uniform_real_distribution<double> spike_factor(10.0, 50.0);
        double factor = spike_factor(rng_);

        double packet_rate = BASE_PACKET_RATE * factor;
        double connection_rate = BASE_CONNECTION_RATE * factor * 0.8; // slightly lower than packet rate
        double port_diversity = BASE_PORT_DIVERSITY;  // not diverse in DDoS

        return TrafficFeatures(packet_rate, connection_rate, port_diversity,
                              0, 0, 0, 0, 0);
    }

    // Generate port-scan-like traffic: high port diversity AND high connection rate
    TrafficFeatures generatePortScan() const {
        // Port scan: many unique ports, many connections
        std::uniform_real_distribution<double> spike_factor(5.0, 20.0);
        double factor = spike_factor(rng_);

        double packet_rate = BASE_PACKET_RATE;
        double connection_rate = BASE_CONNECTION_RATE * factor;
        double port_diversity = BASE_PORT_DIVERSITY * factor;

        return TrafficFeatures(packet_rate, connection_rate, port_diversity,
                              0, 0, 0, 0, 0);
    }

    // Generate general anomaly: single feature spike
    SimulationResult generateGeneralAnomaly(size_t feature_index = 0) const {
        SimulationResult result;
        result.scenario = ScenarioType::GENERAL_ANOMALY;
        result.timestamp_seconds = 0;

        // First get normal features
        TrafficFeatures normal = generateNormal(1.0, true);

        // Modify only the specified feature
        double* all_features = new double[8]{
            normal.packetRate(), normal.connectionRate(), normal.portDiversity(),
            normal.byteRate(), normal.sourceIpDiversity(), normal.repeatedConnectionAttempts(),
            normal.avgPacketSize(), normal.protocolDistribution()
        };

        // Spike the target feature
        std::uniform_real_distribution<double> spike(5.0, 20.0);
        all_features[feature_index] *= spike(rng_);

        result.features = TrafficFeatures(
            all_features[0], all_features[1], all_features[2],
            all_features[3], all_features[4], all_features[5],
            all_features[6], all_features[7]
        );

        delete[] all_features;

        std::map<size_t, std::string> names{{0, "packet_rate"}, {1, "connection_rate"},
            {2, "port_diversity"}, {3, "byte_rate"}, {4, "source_ip_diversity"},
            {5, "repeated_connection_attempts"}, {6, "avg_packet_size"}, {7, "protocol_distribution"}};
        result.description = "General anomaly (single feature spike: " + names[feature_index] + ")";

        return result;
    }

    // Generate legitimate step-up traffic (gradual increase)
    TrafficFeatures generateStepUp(double current_rate = 1.0, double step = 0.1) const {
        double new_rate = current_rate + step;
        return generateNormal(new_rate, true);
    }

    // Generate slow-ramp traffic (gradually increasing over time)
    TrafficFeatures generateSlowRamp(double progression = 0.01) const {
        std::uniform_real_distribution<double> ramp_factor(1.0, 1.1);
        double rate = 1.0 + progression * ramp_factor(rng_);
        return generateNormal(rate, true);
    }

    // Generate attack poisoning scenario (maliciously crafted to evade detection)
    SimulationResult generatePoisoningAttack() const {
        SimulationResult result;
        result.scenario = ScenarioType::ATTACK_POISONING;
        result.timestamp_seconds = 0;

        // Poisoning attack: moderate values that look suspicious when combined
        // but don't trigger individual thresholds
        double packet_rate = BASE_PACKET_RATE * 2.8;  // Just below DDoS threshold
        double connection_rate = BASE_CONNECTION_RATE * 3.2;  // High but not extreme
        double port_diversity = BASE_PORT_DIVERSITY * 0.5;  // Low (like DDoS, not scan)

        result.features = TrafficFeatures(packet_rate, connection_rate, port_diversity,
                                         BASE_BYTE_RATE, BASE_SOURCE_IP_DIVERSITY,
                                         BASE_REPEATED_ATTEMPTS, BASE_AVG_PACKET_SIZE,
                                         BASE_PROTOCOL_DIST);
        result.description = "Attack poisoning - moderate values designed to evade detection";

        return result;
    }

    // Generate legitimate spike (sudden but short-lived burst)
    TrafficFeatures generateLegitimateSpike() const {
        // Spike but within reasonable bounds
        std::uniform_real_distribution<double> spike(2.0, 4.0);
        return generateNormal(spike(rng_), true);
    }

    // Full scenario generation by type
    SimulationResult generateScenario(ScenarioType type, double parameter = 0.0) const {
        SimulationResult result;
        result.timestamp_seconds = 0;

        switch (type) {
            case ScenarioType::NORMAL:
                result.features = generateNormal(1.0 + parameter, true);
                result.scenario = type;
                result.description = "Normal traffic baseline";
                break;

            case ScenarioType::NORMAL_STEP_UP:
                result.features = generateStepUp(1.0, parameter > 0 ? parameter : 0.1);
                result.scenario = type;
                result.description = "Legitimate step-up in traffic";
                break;

            case ScenarioType::NORMAL_SLOW_RAMP:
                result.features = generateSlowRamp(parameter);
                result.scenario = type;
                result.description = "Slow ramp traffic increase";
                break;

            case ScenarioType::DDoS_LIKE:
                result.features = generateDDOS();
                result.scenario = type;
                result.description = "DDoS-like volumetric attack";
                break;

            case ScenarioType::PORT_SCAN_LIKE:
                result.features = generatePortScan();
                result.scenario = type;
                result.description = "Port scan-like reconnaissance";
                break;

            case ScenarioType::GENERAL_ANOMALY:
                result = generateGeneralAnomaly(static_cast<size_t>(parameter) % 8);
                break;

            case ScenarioType::ATTACK_POISONING:
                result = generatePoisoningAttack();
                break;

            case ScenarioType::LEGITIMATE_SPIKE:
                result.features = generateLegitimateSpike();
                result.scenario = type;
                result.description = "Legitimate traffic spike";
                break;
        }

        return result;
    }

    // Generate a sequence of scenarios for integration testing
    std::vector<SimulationResult> generateSequence(
        const std::vector<std::pair<ScenarioType, int>>& scenarios_with_counts) const {
        std::vector<SimulationResult> results;
        size_t event_id = 0;

        for (const auto& pair : scenarios_with_counts) {
            ScenarioType type = pair.first;
            int count = pair.second;

            for (int i = 0; i < count; i++) {
                SimulationResult result = generateScenario(type, static_cast<double>(i));
                result.timestamp_seconds = static_cast<double>(event_id * 10);
                results.push_back(result);
                event_id++;
            }
        }

        return results;
    }

    // Scenario mix for testing detector behavior
    std::vector<SimulationResult> generateTestScenarioMix() const {
        return generateSequence({
            {ScenarioType::NORMAL, 30},           // Warmup period
            {ScenarioType::NORMAL, 10},           // Stable normal
            {ScenarioType::DDoS_LIKE, 3},         // DDoS attack
            {ScenarioType::NORMAL, 5},            // Recovery
            {ScenarioType::PORT_SCAN_LIKE, 2},    // Port scan
            {ScenarioType::NORMAL, 5},            // Recovery
            {ScenarioType::GENERAL_ANOMALY, 8},   // Various single-feature anomalies
            {ScenarioType::NORMAL, 5},            // Recovery
            {ScenarioType::LEGITIMATE_SPIKE, 3},  // Legitimate spikes
            {ScenarioType::NORMAL_SLOW_RAMP, 5},  // Slow ramp
            {ScenarioType::ATTACK_POISONING, 1}   // Poisoning attempt
        });
    }
};

} // namespace TrafficSimulator

#endif // TRAFFIC_SIMULATOR_H