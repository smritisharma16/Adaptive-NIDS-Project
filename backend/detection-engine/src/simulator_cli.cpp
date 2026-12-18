/**
 * Traffic Simulator CLI for Adaptive NIDS
 *
 * Generates synthetic traffic with deterministic seeds for testing the detection engine.
 * Supports normal, DDoS-like, port-scan-like, general-anomaly, legitimate step-up,
 * slow-ramp, and attack-poisoning scenarios.
 */

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstring>
#include "traffic_simulator.h"
#include "traffic_features.h"
#include "detector.h"

// Usage helper
void printUsage(const char* prog_name) {
    std::cerr << "Usage: " << prog_name << " [options] <scenario>...\n"
              << "Scenarios: normal, ddos, portscan, general, stepup, slowramp, poisoning, spike\n"
              << "Options:\n"
              << "  --seed <n>         Random seed (default: 42)\n"
              << "  --events <n>       Number of events for scenario (default: 1)\n"
              << "  --window <n>       Window duration in ms (default: 1000)\n"
              << "  --output <file>    Output to file as JSON instead of stdout\n"
              << "  --help             Show this help\n"
              << "\n"
              << "Examples:\n"
              << "  " << prog_name << " normal --events 50\n"
              << "  " << prog_name << " ddos --seed 12345\n"
              << "  " << prog_name << " normal ddos portscan --output scenarios.json\n";
}

// Convert scenario name to type
TrafficSimulator::ScenarioType parseScenarioType(const std::string& name) {
    if (name == "normal") return TrafficSimulator::ScenarioType::NORMAL;
    if (name == "ddos") return TrafficSimulator::ScenarioType::DDoS_LIKE;
    if (name == "portscan") return TrafficSimulator::ScenarioType::PORT_SCAN_LIKE;
    if (name == "general") return TrafficSimulator::ScenarioType::GENERAL_ANOMALY;
    if (name == "stepup") return TrafficSimulator::ScenarioType::NORMAL_STEP_UP;
    if (name == "slowramp") return TrafficSimulator::ScenarioType::NORMAL_SLOW_RAMP;
    if (name == "poisoning") return TrafficSimulator::ScenarioType::ATTACK_POISONING;
    if (name == "spike") return TrafficSimulator::ScenarioType::LEGITIMATE_SPIKE;
    return TrafficSimulator::ScenarioType::NORMAL;  // default
}

// JSON escape
std::string escapeJson(const std::string& s) {
    std::ostringstream o;
    for (char c : s) {
        switch (c) {
            case '"': o << "\\\""; break;
            case '\\': o << "\\\\"; break;
            case '\n': o << "\\n"; break;
            case '\r': o << "\\r"; break;
            case '\t': o << "\\t"; break;
            default: o << c;
        }
    }
    return o.str();
}

// Helper function to convert ScenarioType to string
const char* getScenarioString(TrafficSimulator::ScenarioType type) {
    static const char* strings[] = {
        "NORMAL",
        "NORMAL_STEP_UP",
        "NORMAL_SLOW_RAMP",
        "DDoS_LIKE",
        "PORT_SCAN_LIKE",
        "GENERAL_ANOMALY",
        "ATTACK_POISONING",
        "LEGITIMATE_SPIKE"
    };
    return strings[static_cast<int>(type)];
}

int main(int argc, char* argv[]) {
    uint64_t seed = 42;
    int events_per_scenario = 1;
    std::vector<std::string> scenario_names;
    std::string output_file;

    // Parse arguments
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];

        if (arg == "--help") {
            printUsage(argv[0]);
            return 0;
        }
        else if (arg == "--seed" && i + 1 < argc) {
            seed = std::stoull(argv[++i]);
        }
        else if (arg == "--events" && i + 1 < argc) {
            events_per_scenario = std::atoi(argv[++i]);
        }
        else if (arg == "--window" && i + 1 < argc) {
            // Window handled in simulator
            i++;
        }
        else if (arg == "--output" && i + 1 < argc) {
            output_file = argv[++i];
        }
        else if (arg.substr(0, 2) != "--") {
            scenario_names.push_back(arg);
        }
    }

    if (scenario_names.empty()) {
        // Default: generate test scenario mix
        scenario_names = {"normal", "ddos", "portscan", "general", "stepup", "slowramp"};
    }

    TrafficSimulator::Simulator sim(seed);
    std::vector<TrafficSimulator::SimulationResult> results;

    // Generate scenarios
    for (const auto& name : scenario_names) {
        TrafficSimulator::ScenarioType type = parseScenarioType(name);

        for (int i = 0; i < events_per_scenario; i++) {
            TrafficSimulator::SimulationResult result = sim.generateScenario(type, static_cast<double>(i));
            results.push_back(result);
        }
    }

    // Output as JSON
    std::ostringstream json;
    json << "{\n"
         << "  \"seed\": " << seed << ",\n"
         << "  \"total_events\": " << results.size() << ",\n"
         << "  \"scenarios\": [\n";

    for (size_t i = 0; i < results.size(); i++) {
        const auto& r = results[i];
        json << "    {\n"
             << "      \"event_id\": " << i << ",\n"
             << "      \"scenario\": \"" << getScenarioString(r.scenario) << "\",\n"
             << "      \"description\": \"" << escapeJson(r.description) << "\",\n"
             << "      \"features\": {\n"
             << "        \"packet_rate\": " << std::fixed << r.features.packetRate() << ",\n"
             << "        \"connection_rate\": " << r.features.connectionRate() << ",\n"
             << "        \"port_diversity\": " << r.features.portDiversity() << ",\n"
             << "        \"byte_rate\": " << r.features.byteRate() << ",\n"
             << "        \"source_ip_diversity\": " << r.features.sourceIpDiversity() << ",\n"
             << "        \"repeated_connection_attempts\": " << r.features.repeatedConnectionAttempts() << ",\n"
             << "        \"avg_packet_size\": " << r.features.avgPacketSize() << ",\n"
             << "        \"protocol_distribution\": " << r.features.protocolDistribution() << "\n"
             << "      }\n"
             << "    }";

        if (i < results.size() - 1) {
            json << ",";
        }
        json << "\n";
    }

    json << "  ]\n"
         << "}\n";

    if (output_file.empty()) {
        std::cout << json.str();
    } else {
        std::ofstream out(output_file);
        if (!out) {
            std::cerr << "Error: Cannot open output file: " << output_file << std::endl;
            return 1;
        }
        out << json.str();
        out.close();
        std::cerr << "Output written to: " << output_file << std::endl;
    }

    return 0;
}