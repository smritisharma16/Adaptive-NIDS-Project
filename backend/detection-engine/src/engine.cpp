/**
 * Persistent Detection Engine Main
 *
 * Implements the PREPARE -> PERSIST -> COMMIT -> ACK -> COMPLETED sequential processing protocol
 * Each observation is processed in order, with state persisted to MongoDB after each step.
 */

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <map>
#include <queue>
#include <mutex>
#include <condition_variable>
#include <thread>
#include <chrono>
#include <iomanip>
#include <cmath>
#include <limits>
#include <algorithm>
#include <cctype>
#include <stdexcept>
#include "detector.h"

// JSON escape utility for strings
std::string escapeJson(const std::string& s) {
    std::ostringstream o;
    for (char c : s) {
        switch (c) {
            case '"': o << "\\\""; break;
            case '\\': o << "\\\\"; break;
            case '\b': o << "\\b"; break;
            case '\f': o << "\\f"; break;
            case '\n': o << "\\n"; break;
            case '\r': o << "\\r"; break;
            case '\t': o << "\\t"; break;
            default:
                if ('\x00' <= c && c <= '\x1f') {
                    o << "\\u" << std::hex << std::setw(4) << std::setfill('0') << (int)c;
                } else {
                    o << c;
                }
        }
    }
    return o.str();
}

std::string doubleToJson(double d) {
    if (!std::isfinite(d)) return "null";
    std::ostringstream o;
    o << std::setprecision(15) << d;
    return o.str();
}

// Detection status to string
std::string statusToString(DetectionStatus s) {
    switch (s) {
        case DetectionStatus::WARMUP: return "WARMUP";
        case DetectionStatus::NORMAL: return "NORMAL";
        case DetectionStatus::DDOS_LIKE: return "DDOS_LIKE";
        case DetectionStatus::PORT_SCAN_LIKE: return "PORT_SCAN_LIKE";
        case DetectionStatus::GENERAL_ANOMALY: return "GENERAL_ANOMALY";
        default: return "UNKNOWN";
    }
}

struct EngineCliConfig {
    double k_factor = 3.0;
    size_t window_size = 30;
    size_t warmup_observations = 30;
    double epsilon = 1.0;
};

size_t parsePositiveSizeT(const std::string& raw, const char* field_name) {
    size_t start = raw.find_first_not_of(" \t\r\n");
    size_t end = raw.find_last_not_of(" \t\r\n");
    if (start == std::string::npos) {
        throw std::invalid_argument(std::string(field_name) + " must be a positive integer");
    }
    std::string trimmed = raw.substr(start, end - start + 1);
    if (trimmed.empty() || !std::all_of(trimmed.begin(), trimmed.end(), [](unsigned char c) { return std::isdigit(c); })) {
        throw std::invalid_argument(std::string(field_name) + " must be a positive integer");
    }
    unsigned long long val = std::stoull(trimmed);
    if (val == 0) {
        throw std::invalid_argument(std::string(field_name) + " must be greater than zero");
    }
    return static_cast<size_t>(val);
}

bool tryParseStrictDouble(const std::string& raw, double& outVal) {
    size_t start = raw.find_first_not_of(" \t\r\n");
    size_t end = raw.find_last_not_of(" \t\r\n");
    if (start == std::string::npos) return false;
    std::string trimmed = raw.substr(start, end - start + 1);
    if (trimmed.empty() || trimmed == "null") return false;
    try {
        size_t consumed = 0;
        double val = std::stod(trimmed, &consumed);
        if (consumed != trimmed.size()) return false;
        if (!std::isfinite(val)) return false;
        outVal = val;
        return true;
    } catch (...) {
        return false;
    }
}

// Parse command line arguments (--k=, --window=, --warmup=, --epsilon=)
EngineCliConfig parseCliConfig(int argc, char* argv[]) {
    EngineCliConfig cfg;
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if (arg.find("--k=") == 0) {
            cfg.k_factor = std::stod(arg.substr(4));
        } else if (arg.find("--window=") == 0) {
            cfg.window_size = parsePositiveSizeT(arg.substr(9), "window_size");
        } else if (arg.find("--warmup=") == 0) {
            cfg.warmup_observations = parsePositiveSizeT(arg.substr(9), "warmup_observations");
        } else if (arg.find("--epsilon=") == 0) {
            cfg.epsilon = std::stod(arg.substr(10));
        }
    }
    return cfg;
}

// Helper to extract string value from JSON (handles "key":"value" or "key": "value")
std::string extractJsonString(const std::string& json, const std::string& key) {
    std::string pattern1 = "\"" + key + "\":\"";
    size_t pos = json.find(pattern1);
    if (pos != std::string::npos) {
        pos += pattern1.length();
        size_t end = json.find("\"", pos);
        if (end != std::string::npos) {
            return json.substr(pos, end - pos);
        }
    }

    std::string pattern2 = "\"" + key + "\": \"";
    pos = json.find(pattern2);
    if (pos != std::string::npos) {
        pos += pattern2.length();
        size_t end = json.find("\"", pos);
        if (end != std::string::npos) {
            return json.substr(pos, end - pos);
        }
    }
    return "";
}

// Helper to extract raw JSON token for a numeric/null field
std::string extractJsonNumber(const std::string& json, const std::string& key) {
    std::string pattern = "\"" + key + "\":";
    size_t pos = json.find(pattern);
    if (pos != std::string::npos) {
        pos += pattern.length();
        while (pos < json.length() && (json[pos] == ' ' || json[pos] == '\t')) pos++;
        size_t end = json.find_first_of(",}]", pos);
        std::string token = (end != std::string::npos) ? json.substr(pos, end - pos) : json.substr(pos);
        size_t last = token.find_last_not_of(" \t\r\n");
        if (last == std::string::npos) return "";
        return token.substr(0, last + 1);
    }
    return "";
}

// Helper to parse detection status from string
DetectionStatus parseDetectionStatus(const std::string& statusStr) {
    if (statusStr == "WARMUP") return DetectionStatus::WARMUP;
    if (statusStr == "NORMAL") return DetectionStatus::NORMAL;
    if (statusStr == "DDOS_LIKE") return DetectionStatus::DDOS_LIKE;
    if (statusStr == "PORT_SCAN_LIKE") return DetectionStatus::PORT_SCAN_LIKE;
    if (statusStr == "GENERAL_ANOMALY") return DetectionStatus::GENERAL_ANOMALY;
    throw std::runtime_error("Unknown DetectionStatus: " + statusStr);
}

// Helper to extract array of recovery observations (fails closed on malformed entries)
std::vector<RecoveryObservation> extractRecoveryObservations(const std::string& json) {
    static const char* feature_keys[8] = {
        "packet_rate", "connection_rate", "port_diversity", "byte_rate",
        "source_ip_diversity", "repeated_connection_attempts", "avg_packet_size", "protocol_distribution"
    };

    std::vector<RecoveryObservation> observations;
    size_t keyPos = json.find("\"observations\"");
    if (keyPos == std::string::npos) return observations;

    size_t colonPos = json.find(':', keyPos + 14);
    if (colonPos == std::string::npos) {
        throw std::runtime_error("Malformed observations field in RECOVER payload");
    }
    size_t pos = colonPos + 1;
    while (pos < json.length() && (json[pos] == ' ' || json[pos] == '\t')) pos++;
    if (pos >= json.length() || json[pos] != '[') {
        throw std::runtime_error("observations must be a JSON array");
    }

    pos++; // skip '['
    int depth = 1;
    bool inString = false;
    bool escaped = false;
    std::string currentObj;

    while (pos < json.length() && depth > 0) {
        char c = json[pos];
        if (inString) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                inString = false;
            }
            if (depth >= 2) currentObj += c;
            pos++;
            continue;
        }
        if (c == '"') {
            inString = true;
        } else if (c == '{') {
            depth++;
            if (depth == 2) currentObj.clear();
        } else if (c == '}') {
            depth--;
            if (depth == 1) {
                RecoveryObservation obs;
                obs.event_id = extractJsonString(currentObj, "event_id");
                obs.processing_sequence = extractJsonString(currentObj, "processing_sequence");

                for (size_t i = 0; i < 8; i++) {
                    std::string tok = extractJsonNumber(currentObj, feature_keys[i]);
                    bool isCore = (i < 3);
                    if (tok.empty() || tok == "null") {
                        if (isCore) {
                            throw std::runtime_error(std::string("Missing numeric feature in recovery observation: ") + feature_keys[i]);
                        }
                        obs.has_feature[i] = false;
                        obs.features[i] = 0.0;
                    } else {
                        double val = 0.0;
                        if (!tryParseStrictDouble(tok, val) || val < 0) {
                            throw std::runtime_error(std::string("Invalid numeric feature in recovery observation: ") + feature_keys[i]);
                        }
                        obs.has_feature[i] = true;
                        obs.features[i] = val;
                    }
                }

                std::string status_str = extractJsonString(currentObj, "detection_status");
                obs.detection_status = parseDetectionStatus(status_str);
                observations.push_back(obs);
                currentObj.clear();
            }
        } else if (c == ']' && depth == 1) {
            depth = 0;
            break;
        }
        if (depth >= 2) currentObj += c;
        pos++;
    }
    if (depth != 0) {
        throw std::runtime_error("Unterminated observations array in RECOVER payload");
    }
    return observations;
}

// Send error response
void sendError(const std::string& message, const std::string& event_id = "", const std::string& processing_sequence = "") {
    std::ostringstream response;
    response << "{\"status\":\"ERROR\",\"message\":\"" << escapeJson(message) << "\"";
    if (!event_id.empty()) response << ",\"event_id\":\"" << escapeJson(event_id) << "\"";
    if (!processing_sequence.empty()) response << ",\"processing_sequence\":\"" << escapeJson(processing_sequence) << "\"";
    response << "}" << std::endl;
    std::cout << response.str() << std::flush;
}

// Send PREPARED response
void sendPrepared(const std::string& event_id, const std::string& processing_sequence, const PreparedResult& result) {
    std::ostringstream response;
    response << "{"
             << "\"stage\":\"PREPARED\""
             << ",\"event_id\":\"" << escapeJson(event_id) << "\""
             << ",\"processing_sequence\":\"" << escapeJson(processing_sequence) << "\""
             << ",\"detection_result\":\"" << statusToString(result.status) << "\""
             << ",\"baseline_stats\":{";

    const char* feature_names[8] = {
        "packet_rate", "connection_rate", "port_diversity", "byte_rate",
        "source_ip_diversity", "repeated_connection_attempts", "avg_packet_size", "protocol_distribution"
    };

    for (int i = 0; i < 8; i++) {
        if (i > 0) response << ",";
        response << "\"mean_" << feature_names[i] << "\":"
                 << (result.has_stats[i] ? doubleToJson(result.means[i]) : "null");
    }
    for (int i = 0; i < 8; i++) {
        response << ",\"stddev_" << feature_names[i] << "\":"
                 << (result.has_stats[i] ? doubleToJson(result.stddevs[i]) : "null");
    }
    for (int i = 0; i < 8; i++) {
        response << ",\"upper_threshold_" << feature_names[i] << "\":"
                 << (result.has_stats[i] ? doubleToJson(result.upper_thresholds[i]) : "null");
    }
    for (int i = 0; i < 8; i++) {
        response << ",\"lower_threshold_" << feature_names[i] << "\":"
                 << (result.has_stats[i] ? doubleToJson(result.lower_thresholds[i]) : "null");
    }
    for (int i = 0; i < 8; i++) {
        response << ",\"z_score_" << feature_names[i] << "\":"
                 << (result.has_z_score[i] ? doubleToJson(result.z_scores[i]) : "null");
    }

    response << ",\"max_z_score\":" << doubleToJson(result.max_z_score) << ","
             << "\"k_factor\":" << doubleToJson(result.k_factor) << ","
             << "\"epsilon\":" << doubleToJson(result.epsilon) << ","
             << "\"window_size\":" << result.window_size << ","
             << "\"warmup_count\":" << result.warmup_count << ","
             << "\"warmup_observations\":" << result.warmup_observations << ","
             << "\"is_warmed_up\":" << (result.is_warmed_up ? "true" : "false")
             << "}"
             << ",\"correlated_features\":[";
    for (size_t i = 0; i < result.correlated_features.size(); i++) {
        if (i > 0) response << ",";
        response << "\"" << escapeJson(result.correlated_features[i]) << "\"";
    }
    response << "]"
             << ",\"detection_explanation\":\"" << escapeJson(result.explanation) << "\""
             << "}" << std::endl;
    std::cout << response.str() << std::flush;
}

// Send CONFIGURED response
void sendConfigured(const AnomalyDetector& detector) {
    std::ostringstream response;
    response << "{"
             << "\"stage\":\"CONFIGURED\""
             << ",\"k_factor\":" << doubleToJson(detector.getSensitivity())
             << ",\"window_size\":" << detector.getWindowSize()
             << ",\"warmup_observations\":" << detector.getWarmupObservations()
             << ",\"epsilon\":" << doubleToJson(detector.getEpsilon())
             << ",\"warmup_count\":" << detector.getWarmupCount()
             << ",\"is_warmed_up\":" << (detector.isWarmedUp() ? "true" : "false")
             << "}" << std::endl;
    std::cout << response.str() << std::flush;
}

// Send COMMITTED response
void sendCommitted(const std::string& event_id, const std::string& processing_sequence) {
    std::ostringstream response;
    response << "{"
             << "\"stage\":\"COMMITTED\""
             << ",\"event_id\":\"" << escapeJson(event_id) << "\""
             << ",\"processing_sequence\":\"" << escapeJson(processing_sequence) << "\""
             << "}" << std::endl;
    std::cout << response.str() << std::flush;
}

// Send ABORTED response
void sendAborted(const std::string& event_id, const std::string& processing_sequence) {
    std::ostringstream response;
    response << "{"
             << "\"stage\":\"ABORTED\""
             << ",\"event_id\":\"" << escapeJson(event_id) << "\""
             << ",\"processing_sequence\":\"" << escapeJson(processing_sequence) << "\""
             << "}" << std::endl;
    std::cout << response.str() << std::flush;
}

// Send RECOVERING response
void sendRecovering() {
    std::cout << "{\"stage\":\"RECOVERING\"}" << std::endl << std::flush;
}

// Send READY response
void sendReady(size_t loaded_count) {
    std::ostringstream response;
    response << "{"
             << "\"stage\":\"READY\""
             << ",\"recovered_observations\":" << loaded_count
             << "}" << std::endl;
    std::cout << response.str() << std::flush;
}

// Send COMPLETED response (for backward compatibility - after commit)
void sendCompleted(const std::string& event_id, const std::string& processing_sequence,
                   const TrafficFeatures& features, DetectionStatus status, const AnomalyDetector& detector, double k_factor) {
    std::ostringstream response;
    response << "{"
             << "\"stage\":\"COMPLETED\""
             << ",\"event_id\":\"" << escapeJson(event_id) << "\""
             << ",\"processing_sequence\":\"" << escapeJson(processing_sequence) << "\""
             << ",\"traffic_features\":{"
             << "\"packet_rate\":" << doubleToJson(features.packetRate()) << ","
             << "\"connection_rate\":" << doubleToJson(features.connectionRate()) << ","
             << "\"port_diversity\":" << doubleToJson(features.portDiversity()) << ","
             << "\"byte_rate\":" << (features.hasFeature(3) ? doubleToJson(features.byteRate()) : "null") << ","
             << "\"source_ip_diversity\":" << (features.hasFeature(4) ? doubleToJson(features.sourceIpDiversity()) : "null") << ","
             << "\"repeated_connection_attempts\":" << (features.hasFeature(5) ? doubleToJson(features.repeatedConnectionAttempts()) : "null") << ","
             << "\"avg_packet_size\":" << (features.hasFeature(6) ? doubleToJson(features.avgPacketSize()) : "null") << ","
             << "\"protocol_distribution\":" << (features.hasFeature(7) ? doubleToJson(features.protocolDistribution()) : "null") << "}"
             << ",\"detection_result\":\"" << statusToString(status) << "\"";

    for (int i = 0; i < 8; i++) {
        const auto& baseline = detector.baselineAt(i);
        double mean = baseline.size() > 0 ? baseline.mean() : 0.0;
        double upper = baseline.size() > 0 ? baseline.upperThreshold(k_factor, detector.getEpsilon()) : 0.0;
        double lower = baseline.size() > 0 ? baseline.lowerThreshold(k_factor, detector.getEpsilon()) : 0.0;
        response << ",\"baseline_mean_" << i << "\":" << doubleToJson(mean)
                 << ",\"threshold_upper_" << i << "\":" << doubleToJson(upper)
                 << ",\"threshold_lower_" << i << "\":" << doubleToJson(lower);
    }
    response << "}" << std::endl;
    std::cout << response.str() << std::flush;
}

int main(int argc, char* argv[]) {
    EngineCliConfig cli_cfg;
    try {
        cli_cfg = parseCliConfig(argc, argv);
    } catch (const std::exception& e) {
        std::cerr << "Invalid CLI arguments: " << e.what() << std::endl;
        return 1;
    }

    std::cerr << "Engine starting with k_factor=" << cli_cfg.k_factor
              << ", window_size=" << cli_cfg.window_size
              << ", warmup_observations=" << cli_cfg.warmup_observations
              << ", epsilon=" << cli_cfg.epsilon << std::endl;

    AnomalyDetector detector(
        cli_cfg.k_factor,
        cli_cfg.window_size,
        cli_cfg.warmup_observations,
        cli_cfg.epsilon
    );

    bool recovery_completed = false;

    std::string line;
    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;

        std::string cmd = extractJsonString(line, "cmd");

        if (cmd.empty()) {
            sendError("Missing 'cmd' field");
            continue;
        }

        if (cmd == "RECOVER") {
            if (recovery_completed) {
                sendError("Recovery already completed");
                continue;
            }
            if (detector.hasPending()) {
                sendError("Cannot recover while observation is pending");
                continue;
            }

            sendRecovering();

            std::vector<RecoveryObservation> observations;
            try {
                observations = extractRecoveryObservations(line);
            } catch (const std::exception& e) {
                sendError(std::string("Recovery failed: ") + e.what());
                return 1;
            }

            if (observations.empty()) {
                recovery_completed = true;
                sendReady(0);
                continue;
            }

            try {
                size_t loaded = detector.recover(observations);
                recovery_completed = true;
                sendReady(loaded);
            } catch (const std::exception& e) {
                sendError(std::string("Recovery failed: ") + e.what());
                return 1;
            }
            continue;
        }

        if (!recovery_completed) {
            sendError("Recovery must be completed before processing commands. Send RECOVER first.");
            continue;
        }

        if (cmd == "CONFIGURE") {
            try {
                std::string k_str = extractJsonNumber(line, "k_factor");
                std::string w_str = extractJsonNumber(line, "window_size");
                std::string wu_str = extractJsonNumber(line, "warmup_observations");
                std::string eps_str = extractJsonNumber(line, "epsilon");

                double new_k = k_str.empty() ? detector.getSensitivity() : std::stod(k_str);
                size_t new_window = w_str.empty() ? detector.getWindowSize() : parsePositiveSizeT(w_str, "window_size");
                size_t new_warmup = wu_str.empty() ? detector.getWarmupObservations() : parsePositiveSizeT(wu_str, "warmup_observations");
                double new_eps = eps_str.empty() ? detector.getEpsilon() : std::stod(eps_str);

                detector.configure(new_k, new_window, new_warmup, new_eps);
                sendConfigured(detector);
            } catch (const std::exception& e) {
                sendError(std::string("Configure failed: ") + e.what());
            }
            continue;
        }

        std::string event_id = extractJsonString(line, "event_id");
        std::string processing_sequence = extractJsonString(line, "processing_sequence");

        if (event_id.empty()) {
            sendError("Missing event_id");
            continue;
        }
        if (processing_sequence.empty()) {
            sendError("Missing processing_sequence");
            continue;
        }

        if (!std::all_of(processing_sequence.begin(), processing_sequence.end(),
                         [](unsigned char c) { return std::isdigit(c); })) {
            sendError("Invalid processing_sequence format", event_id, processing_sequence);
            continue;
        }
        try {
            unsigned long long seq_num = std::stoull(processing_sequence);
            if (seq_num == 0) {
                sendError("Invalid processing_sequence: must be positive", event_id, processing_sequence);
                continue;
            }
        } catch (...) {
            sendError("Invalid processing_sequence format", event_id, processing_sequence);
            continue;
        }

        if (cmd == "PREPARE") {
            if (detector.hasPending()) {
                sendError("Another observation is already pending; must COMMIT or ABORT first", event_id, processing_sequence);
                continue;
            }

            static const char* feature_keys[8] = {
                "packet_rate", "connection_rate", "port_diversity", "byte_rate",
                "source_ip_diversity", "repeated_connection_attempts", "avg_packet_size", "protocol_distribution"
            };

            std::array<double, 8> features_arr{};
            std::array<bool, 8> present_arr{{false, false, false, false, false, false, false, false}};
            bool parse_ok = true;

            for (size_t i = 0; i < 8; i++) {
                std::string tok = extractJsonNumber(line, feature_keys[i]);
                bool isCore = (i < 3);
                if (tok.empty() || tok == "null") {
                    if (isCore) {
                        sendError(std::string("Missing required feature value: ") + feature_keys[i], event_id, processing_sequence);
                        parse_ok = false;
                        break;
                    }
                    present_arr[i] = false;
                    features_arr[i] = 0.0;
                } else {
                    double val = 0.0;
                    if (!tryParseStrictDouble(tok, val) || val < 0) {
                        sendError(std::string("Features must be finite and non-negative: ") + feature_keys[i], event_id, processing_sequence);
                        parse_ok = false;
                        break;
                    }
                    present_arr[i] = true;
                    features_arr[i] = val;
                }
            }

            if (!parse_ok) {
                continue;
            }

            try {
                TrafficFeatures features(features_arr, present_arr);
                PreparedResult result = detector.prepare(features, event_id, processing_sequence);
                sendPrepared(event_id, processing_sequence, result);
            } catch (const std::exception& e) {
                sendError(std::string("Prepare failed: ") + e.what(), event_id, processing_sequence);
            }

        } else if (cmd == "COMMIT") {
            try {
                DetectionStatus status = detector.commit(event_id, processing_sequence);
                (void)status;
                sendCommitted(event_id, processing_sequence);
            } catch (const std::exception& e) {
                sendError(std::string("Commit failed: ") + e.what(), event_id, processing_sequence);
            }

        } else if (cmd == "ABORT") {
            try {
                if (!detector.hasPending()) {
                    throw std::runtime_error("No pending observation to abort");
                }
                if (detector.pendingEventId() != event_id || detector.pendingSequence() != processing_sequence) {
                    throw std::runtime_error("event_id or processing_sequence mismatch on ABORT");
                }
                detector.abort();
                sendAborted(event_id, processing_sequence);
            } catch (const std::exception& e) {
                sendError(std::string("Abort failed: ") + e.what(), event_id, processing_sequence);
            }

        } else {
            sendError("Unknown command: " + cmd, event_id, processing_sequence);
        }
    }

    std::cerr << "Engine shutting down" << std::endl;
    return 0;
}
