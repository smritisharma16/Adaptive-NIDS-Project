#ifndef DETECTOR_H
#define DETECTOR_H

#include "traffic_features.h"
#include "rolling_baseline.h"
#include <array>
#include <vector>
#include <string>
#include <set>
#include <algorithm>
#include <cctype>
#include <cmath>
#include <limits>
#include <stdexcept>
#include <sstream>
#include <iomanip>
#include <unordered_set>

enum class DetectionStatus {
    WARMUP,
    NORMAL,
    DDOS_LIKE,
    PORT_SCAN_LIKE,
    GENERAL_ANOMALY
};

// Recovery observation from historical data
// Absent optional extended features have has_feature[i] == false and do not pollute baselines
struct RecoveryObservation {
    std::string event_id;
    std::string processing_sequence;
    std::array<double, 8> features{{0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0}};
    std::array<bool, 8> has_feature{{true, true, true, true, true, true, true, true}};
    DetectionStatus detection_status = DetectionStatus::NORMAL;
};

// Result of a PREPARE evaluation (non-mutating)
struct PreparedResult {
    DetectionStatus status = DetectionStatus::WARMUP;

    // Per-feature statistics
    std::array<double, 8> means{};
    std::array<double, 8> stddevs{};
    std::array<double, 8> upper_thresholds{};
    std::array<double, 8> lower_thresholds{};
    std::array<double, 8> z_scores{};
    std::array<bool, 8> has_stats{};
    std::array<bool, 8> has_z_score{};
    double max_z_score = 0.0;

    // Configuration
    size_t window_size = 30;
    size_t warmup_count = 0;
    size_t warmup_observations = 30;
    double k_factor = 3.0;
    double epsilon = 1.0;
    bool is_warmed_up = false;

    // Correlation analysis
    std::vector<std::string> correlated_features;
    std::string explanation;
};

class AnomalyDetector {
public:
    enum class AdaptationMode { Classic, Winsorized, WinsorizedDrift };

private:
    std::array<RollingBaseline, 8> baselines;
    size_t warmupCount;
    size_t kWindowSize;
    size_t kWarmupObservations;
    double kSensitivity;
    double kEpsilon;
    AdaptationMode adaptationMode_;
    static const size_t kInitMinSamples = 5;

    struct PendingObservation {
        bool has_pending = false;
        std::string event_id;
        std::string processing_sequence;
        TrafficFeatures features;
        DetectionStatus prepared_status = DetectionStatus::WARMUP;
    };
    PendingObservation pending_;

    struct CommittedObservation {
        std::string event_id;
        std::string processing_sequence;
        DetectionStatus status;
    };
    std::vector<CommittedObservation> committed_;

    struct PendingId {
        std::string event_id;
        std::string processing_sequence;
        bool operator==(const PendingId& other) const {
            return event_id == other.event_id && processing_sequence == other.processing_sequence;
        }
    };

    struct PendingIdHash {
        std::size_t operator()(const PendingId& id) const {
            return std::hash<std::string>()(id.event_id) ^ (std::hash<std::string>()(id.processing_sequence) << 1);
        }
    };

    std::unordered_set<PendingId, PendingIdHash> pendingIds_;

    double initialiseClamp(double value, double mean, double sigma) const {
        const double radius = 5.0 * sigma;
        return std::max(mean - radius, std::min(value, mean + radius));
    }

    double winsoriseValue(size_t idx, double value) const {
        const double lower = baselines[idx].lowerThreshold(kSensitivity, kEpsilon);
        const double upper = baselines[idx].upperThreshold(kSensitivity, kEpsilon);
        return std::max(lower, std::min(value, upper));
    }

    void validateParameters(double k, size_t window_size, size_t warmup_observations, double epsilon) const {
        if (!std::isfinite(k) || k < 0) {
            throw std::invalid_argument("k must be finite and non-negative");
        }
        if (window_size == 0) {
            throw std::invalid_argument("window_size must be greater than zero");
        }
        if (warmup_observations == 0) {
            throw std::invalid_argument("warmup_observations must be greater than zero");
        }
        if (!std::isfinite(epsilon) || epsilon < 0) {
            throw std::invalid_argument("epsilon must be finite and non-negative");
        }
    }

    // Minimum baseline samples needed for a feature to participate in classification during warmup
    static const size_t kWarmupMinSamples = 5;

    // Check if a feature can be evaluated for standard classification (S4: requires full window)
    bool canEvaluateFeature(size_t idx, const TrafficFeatures& features) const {
        if (!features.hasFeature(idx)) {
            return false;
        }
        // S4: Eligibility is independent for each feature and requires a complete window.
        return baselines[idx].isReady();
    }

    // Check if a feature can be evaluated during warmup (F3: needs fewer samples, uses k=5)
    bool canEvaluateFeatureWarmup(size_t idx, const TrafficFeatures& features) const {
        if (!features.hasFeature(idx)) {
            return false;
        }
        // During warmup, allow evaluation with at least kInitMinSamples samples
        // Use k=5 sensitivity for warmup (F3: Initialization Clamping)
        return baselines[idx].size() >= kInitMinSamples;
    }


    // F1: Classify against the old baseline, then insert a value winsorized to its old thresholds.
    void insertObservation(size_t idx, double raw_value) {
        double inserted = raw_value;
        if (baselines[idx].isReady()) {
            inserted = std::max(baselines[idx].lowerThreshold(kSensitivity, kEpsilon),
                                std::min(raw_value, baselines[idx].upperThreshold(kSensitivity, kEpsilon)));
        }
        baselines[idx].addObservation(inserted);
    }

    bool exceedsUpperThreshold(size_t idx, double value) const {
        double upper = baselines[idx].upperThreshold(kSensitivity, kEpsilon);
        return value > upper;
    }

    bool exceedsLowerThreshold(size_t idx, double value) const {
        double lower = baselines[idx].lowerThreshold(kSensitivity, kEpsilon);
        return value < lower;
    }

    // Classify an observation against learned baselines for all available features
    DetectionStatus classify(const TrafficFeatures& features) const {
        double max_z = 0.0;
        return classify(features, max_z);
    }

    // Internal classify with z-score tracking
    DetectionStatus classify(const TrafficFeatures& features, double& max_z) const {
        max_z = 0.0;
        bool upper_exceeds[8] = {false};
        bool any_upper = false;

        // Determine if we're in warmup and need warmup-mode evaluation
        bool inWarmup = (warmupCount < kWarmupObservations);

        for (size_t i = 0; i < 8; i++) {
            if (!features.hasFeature(i) || baselines[i].size() == 0) {
                continue;
            }

            // During warmup, allow evaluation with fewer samples (F3: k=5 threshold)
            // Post-warmup, allow evaluation with any samples (S4 applies to insertion, not classification)
            double value = features.at(i);

            if (inWarmup) {
                // During warmup, allow evaluation with at least kInitMinSamples samples
                if (baselines[i].size() < kInitMinSamples) {
                    continue;
                }
                // Use k=5 for warmup threshold detection (F3: Initialization Clamping)
                double warmupUpper = baselines[i].mean() + 5.0 * baselines[i].effectiveStandardDeviation(kEpsilon);
                upper_exceeds[i] = (value > warmupUpper);
                if (upper_exceeds[i]) {
                    any_upper = true;
                    // Compute z-score with epsilon for logging
                    max_z = std::max(max_z, baselines[i].zScore(value, kEpsilon));
                }
            }              else {
                // Post-warmup: require enough samples for reliable classification.
                if (baselines[i].size() < kWarmupMinSamples) {
                    continue;
                }

                upper_exceeds[i] = exceedsUpperThreshold(i, value);
                if (upper_exceeds[i]) {
                    any_upper = true;
                    max_z = std::max(max_z, baselines[i].zScore(value, kEpsilon));
                }
            }            
        }

        bool ddos_upper = upper_exceeds[0] && upper_exceeds[1];
        bool port_scan_upper = upper_exceeds[2] && upper_exceeds[1];

        // S5: Anomaly detection is asymmetric - only upper threshold violations
        // indicate positive anomalies (traffic spikes). Lower threshold violations
        // indicate traffic drops but are not considered anomalies for this NIDS.
        bool general_anomaly = any_upper;

        if (ddos_upper || port_scan_upper) {
            if (ddos_upper && port_scan_upper) {
                const double zp = baselines[0].zScore(features.at(0), kEpsilon);
                const double zd = baselines[2].zScore(features.at(2), kEpsilon);
                return zp >= zd ? DetectionStatus::DDOS_LIKE : DetectionStatus::PORT_SCAN_LIKE;
            }
            return ddos_upper ? DetectionStatus::DDOS_LIKE : DetectionStatus::PORT_SCAN_LIKE;
        }
        if (general_anomaly) {
            return DetectionStatus::GENERAL_ANOMALY;
        }
        return DetectionStatus::NORMAL;
    }

    PreparedResult buildPreparedResult(DetectionStatus status, const TrafficFeatures& features) const {
        PreparedResult result;
        result.status = status;

        for (size_t i = 0; i < 8; i++) {
            bool hasBaseline = baselines[i].size() > 0;
            bool isCore = (i < 3);

            if (hasBaseline) {
                result.means[i] = baselines[i].mean();
                result.stddevs[i] = baselines[i].effectiveStandardDeviation(kEpsilon);
                result.upper_thresholds[i] = baselines[i].upperThreshold(kSensitivity, kEpsilon);
                result.lower_thresholds[i] = baselines[i].lowerThreshold(kSensitivity, kEpsilon);
                result.has_stats[i] = true;

                if (features.hasFeature(i)) {
                    result.z_scores[i] = baselines[i].zScore(features.at(i), kEpsilon);
                    result.has_z_score[i] = true;
                } else {
                    result.z_scores[i] = std::numeric_limits<double>::quiet_NaN();
                    result.has_z_score[i] = false;
                }
            } else if (isCore) {
                // Core 3 features always emit numeric baseline stats (0.0 prior to first commit)
                result.means[i] = 0.0;
                result.stddevs[i] = 0.0;
                result.upper_thresholds[i] = 0.0;
                result.lower_thresholds[i] = 0.0;
                result.z_scores[i] = 0.0;
                result.has_stats[i] = true;
                result.has_z_score[i] = true;
            } else {
                // Unavailable extended feature baseline remains unset (serialized as null, never fake 0)
                result.means[i] = std::numeric_limits<double>::quiet_NaN();
                result.stddevs[i] = std::numeric_limits<double>::quiet_NaN();
                result.upper_thresholds[i] = std::numeric_limits<double>::quiet_NaN();
                result.lower_thresholds[i] = std::numeric_limits<double>::quiet_NaN();
                result.z_scores[i] = std::numeric_limits<double>::quiet_NaN();
                result.has_stats[i] = false;
                result.has_z_score[i] = false;
            }
        }

        double max_z = 0.0;
        for (size_t i = 0; i < 8; i++) {
            if (result.has_z_score[i] && std::isfinite(result.z_scores[i])) {
                double abs_z = std::abs(result.z_scores[i]);
                if (abs_z > max_z) {
                    max_z = abs_z;
                }
            }
        }
        result.max_z_score = max_z;

        result.window_size = kWindowSize;
        result.warmup_count = warmupCount;
        result.warmup_observations = kWarmupObservations;
        result.k_factor = kSensitivity;
        result.epsilon = kEpsilon;
        result.is_warmed_up = (warmupCount >= kWarmupObservations);

        if (status == DetectionStatus::WARMUP) {
            std::ostringstream oss;
            oss << "Warmup observation (" << (warmupCount + 1) << "/" << kWarmupObservations << ")";
            result.explanation = oss.str();
        } else if (status == DetectionStatus::NORMAL) {
            result.explanation = "Traffic within adaptive statistical thresholds";
        } else {
            for (size_t i = 0; i < 8; i++) {
                if (canEvaluateFeature(i, features) &&
                    (features.at(i) > result.upper_thresholds[i] || features.at(i) < result.lower_thresholds[i])) {
                    result.correlated_features.push_back(TrafficFeatures::featureName(i));
                }
            }

            std::ostringstream oss;
            oss << std::fixed << std::setprecision(2);
            if (status == DetectionStatus::DDOS_LIKE) {
                oss << "DDoS-like traffic (volumetric): packet_rate=" << features.packetRate()
                    << " (threshold " << result.upper_thresholds[0] << ", z=" << result.z_scores[0] << ")"
                    << " and connection_rate=" << features.connectionRate()
                    << " (threshold " << result.upper_thresholds[1] << ", z=" << result.z_scores[1] << ")";
            } else if (status == DetectionStatus::PORT_SCAN_LIKE) {
                oss << "Port-scan-like traffic: port_diversity=" << features.portDiversity()
                    << " (threshold " << result.upper_thresholds[2] << ", z=" << result.z_scores[2] << ")"
                    << " and connection_rate=" << features.connectionRate()
                    << " (threshold " << result.upper_thresholds[1] << ", z=" << result.z_scores[1] << ")";
            } else {
                oss << "General anomaly detected (max z-score=" << result.max_z_score << ")";
            }
            result.explanation = oss.str();
        }

        return result;
    }

    void clearPending() {
        pending_.has_pending = false;
        pending_.event_id.clear();
        pending_.processing_sequence.clear();
        pending_.features = TrafficFeatures();
        pending_.prepared_status = DetectionStatus::WARMUP;
        pendingIds_.clear();
    }

public:
    explicit AnomalyDetector(double k,
                             size_t window_size = 30,
                             size_t warmup_observations = 30,
                             double epsilon = 1.0,
                             AdaptationMode adaptation_mode = AdaptationMode::WinsorizedDrift)
        : warmupCount(0),
          kWindowSize(window_size),
          kWarmupObservations(warmup_observations),
          kSensitivity(k),
          kEpsilon(epsilon),
          adaptationMode_(adaptation_mode) {
        validateParameters(k, window_size, warmup_observations, epsilon);
        for (size_t i = 0; i < 8; i++) {
            baselines[i] = RollingBaseline(kWindowSize);
        }
    }

    ~AnomalyDetector() {
        clearPending();
    }

    // Reconfigure detector parameters dynamically (only when no observation is pending)
    void configure(double k, size_t window_size, size_t warmup_observations, double epsilon) {
        if (pending_.has_pending) {
            throw std::runtime_error("Cannot reconfigure detector while observation is pending");
        }
        validateParameters(k, window_size, warmup_observations, epsilon);
        kSensitivity = k;
        kWindowSize = window_size;
        kWarmupObservations = warmup_observations;
        kEpsilon = epsilon;
        for (size_t i = 0; i < 8; i++) {
            baselines[i].setWindowSize(window_size);
        }
    }

    // PREPARE: evaluate against current baseline WITHOUT modifying it
    PreparedResult prepare(const TrafficFeatures& features,
                           const std::string& event_id,
                           const std::string& processing_sequence) {
        if (pending_.has_pending) {
            throw std::runtime_error("Another observation is already pending; must COMMIT or ABORT first");
        }
        if (event_id.empty()) {
            throw std::invalid_argument("Event ID must not be empty");
        }
        if (processing_sequence.empty()) {
            throw std::invalid_argument("Processing sequence must not be empty");
        }
        if (!std::all_of(processing_sequence.begin(), processing_sequence.end(),
                         [](unsigned char c) { return std::isdigit(c); })) {
            throw std::invalid_argument("Invalid processing_sequence format: must be a positive integer");
        }
        try {
            unsigned long long seq_num = std::stoull(processing_sequence);
            if (seq_num == 0) {
                throw std::invalid_argument("Invalid processing_sequence: must be positive");
            }
        } catch (const std::invalid_argument&) {
            throw;
        } catch (...) {
            throw std::invalid_argument("Invalid processing_sequence format: must be a positive integer");
        }

        // Check for idempotent retry
        for (const auto& committed : committed_) {
            if (committed.event_id == event_id && committed.processing_sequence == processing_sequence) {
                return buildPreparedResult(committed.status, features);
            }
        }

        double max_z = 0.0;
        DetectionStatus status = classify(features, max_z);
        // Global warmup is independent of per-feature readiness. Preserve detected anomalies.
        if (warmupCount < kWarmupObservations && status == DetectionStatus::NORMAL) {
            status = DetectionStatus::WARMUP;
        }

        clearPending();
        pending_.has_pending = true;
        pending_.event_id = event_id;
        pending_.processing_sequence = processing_sequence;
        pending_.features = features;
        pending_.prepared_status = status;
        pendingIds_.insert({event_id, processing_sequence});

        PreparedResult result = buildPreparedResult(status, features);
        result.max_z_score = max_z;
        return result;
    }

    // Commit one evaluated observation, including anomalies, using previous-baseline clamping.
    DetectionStatus commit(const std::string& event_id, const std::string& processing_sequence) {
        for (const auto& committed : committed_) {
            if (committed.event_id == event_id && committed.processing_sequence == processing_sequence) {
                return committed.status;
            }
        }

        if (!pending_.has_pending) {
            throw std::runtime_error("No pending observation to commit");
        }
        if (pending_.event_id != event_id || pending_.processing_sequence != processing_sequence) {
            throw std::runtime_error("event_id or processing_sequence mismatch");
        }

        DetectionStatus status = pending_.prepared_status;

      if (status == DetectionStatus::WARMUP ||
    status == DetectionStatus::NORMAL) {

    for (size_t i = 0; i < 8; i++) {
        if (pending_.features.hasFeature(i)) {
            insertObservation(i, pending_.features.at(i));
        }
    }
}

if (status == DetectionStatus::WARMUP) {
    ++warmupCount;
}

        committed_.push_back({event_id, processing_sequence, status});
        clearPending();

        return status;
    }

    // ABORT: discard pending observation without modifying baselines
    void abort() {
        if (!pending_.has_pending) {
            throw std::runtime_error("No pending observation to abort");
        }
        clearPending();
    }

    // RECOVERY: restore baselines directly from accepted WARMUP/NORMAL observations
    // Only restores features that were actually measured (has_feature[j] == true).
    size_t recover(const std::vector<RecoveryObservation>& observations) {
        for (size_t i = 0; i < 8; i++) {
            baselines[i] = RollingBaseline(kWindowSize);
        }
        warmupCount = 0;
        committed_.clear();
        clearPending();

        if (observations.empty()) {
            return 0;
        }

        std::set<std::string> seen_sequences;

        for (size_t i = 0; i < observations.size(); i++) {
            const auto& obs = observations[i];

            if (obs.event_id.empty()) {
                throw std::runtime_error("Recovery observation has empty event_id");
            }
            if (obs.processing_sequence.empty()) {
                throw std::runtime_error("Recovery observation has empty processing_sequence");
            }

            const std::string& seq = obs.processing_sequence;
            if (!std::all_of(seq.begin(), seq.end(), [](unsigned char c) { return std::isdigit(c); })) {
                throw std::runtime_error("Invalid processing_sequence format: must be a positive integer");
            }
            try {
                size_t seq_num = std::stoull(seq);
                (void)seq_num;
            } catch (...) {
                throw std::runtime_error("Invalid processing_sequence format: must be a positive integer");
            }

            if (seen_sequences.find(obs.processing_sequence) != seen_sequences.end()) {
                throw std::invalid_argument("Duplicate processing_sequence in recovery data: " + obs.processing_sequence);
            }
            seen_sequences.insert(obs.processing_sequence);

            if (!obs.has_feature[0] || !obs.has_feature[1] || !obs.has_feature[2]) {
                throw std::invalid_argument("Missing core feature in observation with event_id: " + obs.event_id);
            }

            for (size_t j = 0; j < 8; j++) {
                if (!obs.has_feature[j]) {
                    continue;
                }
                if (!std::isfinite(obs.features[j]) || obs.features[j] < 0) {
                    throw std::invalid_argument("Invalid feature value in observation with event_id: " + obs.event_id);
                }
            }

            bool valid_status = (obs.detection_status == DetectionStatus::WARMUP ||
                                 obs.detection_status == DetectionStatus::NORMAL ||
                                 obs.detection_status == DetectionStatus::DDOS_LIKE ||
                                 obs.detection_status == DetectionStatus::PORT_SCAN_LIKE ||
                                 obs.detection_status == DetectionStatus::GENERAL_ANOMALY);
            if (!valid_status) {
                throw std::runtime_error("Invalid detection_status in observation with event_id: " + obs.event_id);
            }
        }

        for (size_t i = 1; i < observations.size(); i++) {
            size_t seq_curr = std::stoull(observations[i].processing_sequence);
            size_t seq_prev = std::stoull(observations[i - 1].processing_sequence);
            if (seq_curr <= seq_prev) {
                throw std::invalid_argument("Recovery observations must be in strictly increasing processing_sequence order");
            }
        }

        size_t loaded = 0;
        for (const auto& obs : observations) {
            if (obs.detection_status == DetectionStatus::WARMUP ||
                obs.detection_status == DetectionStatus::NORMAL) {
                for (size_t j = 0; j < 8; j++) {
                    if (obs.has_feature[j]) {
                        baselines[j].addObservation(obs.features[j]);
                    }
                }
                warmupCount++;
                loaded++;
            }
        }

        return loaded;
    }

    // Single-step API follows the same classify-before-insert path as protocol processing.
    DetectionStatus evaluate(const TrafficFeatures& features) {
        double max_z = 0.0;
        DetectionStatus status = classify(features, max_z);
        if (warmupCount < kWarmupObservations && status == DetectionStatus::NORMAL) {
            status = DetectionStatus::WARMUP;
        }
        if (status == DetectionStatus::NORMAL || status == DetectionStatus::WARMUP) {
            for (size_t i = 0; i < 8; i++) if (features.hasFeature(i)) insertObservation(i, features.at(i));
        }
        ++warmupCount;
        return status;
    }

    bool hasPending() const { return pending_.has_pending; }
    std::string pendingEventId() const { return pending_.event_id; }
    std::string pendingSequence() const { return pending_.processing_sequence; }
    DetectionStatus pendingStatus() const { return pending_.prepared_status; }
    size_t getWarmupCount() const { return warmupCount; }
    size_t getWindowSize() const { return kWindowSize; }
    size_t getWarmupObservations() const { return kWarmupObservations; }
    double getSensitivity() const { return kSensitivity; }
    double getEpsilon() const { return kEpsilon; }
    bool isWarmedUp() const { return warmupCount >= kWarmupObservations; }

    const RollingBaseline& baselineAt(size_t idx) const {
        if (idx >= 8) {
            throw std::out_of_range("Baseline index out of range");
        }
        return baselines[idx];
    }

    const RollingBaseline& baselinePacketRate() const { return baselines[0]; }
    const RollingBaseline& baselineConnectionRate() const { return baselines[1]; }
    const RollingBaseline& baselinePortDiversity() const { return baselines[2]; }

    // SNAPSHOT: serialize current detector state to JSON
    std::string snapshot() const {
        std::ostringstream oss;
        oss << "{";
        oss << "\"window_size\":" << kWindowSize << ",";
        oss << "\"warmup_observations\":" << kWarmupObservations << ",";
        oss << "\"sensitivity\":" << kSensitivity << ",";
        oss << "\"epsilon\":" << kEpsilon << ",";
        oss << "\"warmup_count\":" << warmupCount << ",";
        oss << "\"baselines\":[";
        for (size_t i = 0; i < 8; i++) {
            if (i > 0) oss << ",";
            oss << "{";
            oss << "\"values\":[";
            auto vals = baselines[i].getValues();
            for (size_t j = 0; j < vals.size(); j++) {
                if (j > 0) oss << ",";
                oss << vals[j];
            }
            oss << "],";
            oss << "\"mean\":" << baselines[i].mean() << ",";
            oss << "\"M2\":" << baselines[i].getM2() << ",";
            oss << "\"count\":" << baselines[i].getCount() << ",";
            oss << "\"window_size\":" << baselines[i].getWindowSize();
            oss << "}";
        }
        oss << "]}";
        return oss.str();
    }

    // RESTORE: deserialize detector state from JSON snapshot
    void restore(const std::string& snapshot_json) {
        // Simple JSON parsing for the snapshot format
        // This is a minimal implementation - in production use a JSON library
        size_t pos = 0;

        auto extractNumber = [&](const std::string& key, const std::string& json) -> double {
            size_t keyPos = json.find(key);
            if (keyPos == std::string::npos) return 0.0;
            size_t colonPos = json.find(':', keyPos);
            if (colonPos == std::string::npos) return 0.0;
            size_t start = colonPos + 1;
            while (start < json.size() && (json[start] == ' ' || json[start] == '\t' || json[start] == '\n')) start++;
            size_t end = start;
            while (end < json.size() && (std::isdigit(json[end]) || json[end] == '.' || json[end] == '-')) end++;
            return std::stod(json.substr(start, end - start));
        };

        auto extractSizeT = [&](const std::string& key, const std::string& json) -> size_t {
            return static_cast<size_t>(extractNumber(key, json));
        };

        kWindowSize = extractSizeT("\"window_size\"", snapshot_json);
        kWarmupObservations = extractSizeT("\"warmup_observations\"", snapshot_json);
        kSensitivity = extractNumber("\"sensitivity\"", snapshot_json);
        kEpsilon = extractNumber("\"epsilon\"", snapshot_json);
        warmupCount = extractSizeT("\"warmup_count\"", snapshot_json);

        // Parse baselines
        size_t baselinesStart = snapshot_json.find("\"baselines\":[");
        if (baselinesStart == std::string::npos) {
            throw std::runtime_error("Invalid snapshot format: missing baselines");
        }
        size_t baselinesEnd = snapshot_json.find("]}", baselinesStart);
        std::string baselinesStr = snapshot_json.substr(baselinesStart + 12, baselinesEnd - baselinesStart - 12);

        // Parse each baseline
        size_t bracketPos = 0;
        for (size_t i = 0; i < 8 && bracketPos < baselinesStr.size(); i++) {
            size_t objStart = baselinesStr.find('{', bracketPos);
            if (objStart == std::string::npos) break;
            size_t objEnd = baselinesStr.find('}', objStart);
            std::string objStr = baselinesStr.substr(objStart, objEnd - objStart + 1);
            bracketPos = objEnd + 1;

            // Extract values array
            size_t valsStart = objStr.find("\"values\":[");
            if (valsStart != std::string::npos) {
                size_t valsEnd = objStr.find(']', valsStart);
                std::string valsStr = objStr.substr(valsStart + 10, valsEnd - valsStart - 10);

                // Parse values
                std::vector<double> values;
                size_t valStart = 0;
                while (valStart < valsStr.size()) {
                    while (valStart < valsStr.size() && (valsStr[valStart] == ' ' || valsStr[valStart] == '\t' || valsStr[valStart] == ',')) valStart++;
                    if (valStart >= valsStr.size()) break;
                    size_t valEnd = valStart;
                    while (valEnd < valsStr.size() && (std::isdigit(valsStr[valEnd]) || valsStr[valEnd] == '.' || valsStr[valEnd] == '-')) valEnd++;
                    if (valEnd > valStart) {
                        values.push_back(std::stod(valsStr.substr(valStart, valEnd - valStart)));
                    }
                    valStart = valEnd;
                }

                // Rebuild baseline
                baselines[i] = RollingBaseline(kWindowSize);
                for (double v : values) {
                    baselines[i].addObservation(v);
                }
            }
        }
    }

    // Process: evaluate against current baseline WITHOUT modifying it (R2 minimal protocol)
    // Replaces PREPARE command. Processes features, returns decision, advances state.
    PreparedResult process(const TrafficFeatures& features,
                           const std::string& event_id,
                           const std::string& processing_sequence) {
        if (event_id.empty()) {
            throw std::invalid_argument("Event ID must not be empty");
        }
        if (processing_sequence.empty()) {
            throw std::invalid_argument("Processing sequence must not be empty");
        }
        if (!std::all_of(processing_sequence.begin(), processing_sequence.end(),
                         [](unsigned char c) { return std::isdigit(c); })) {
            throw std::invalid_argument("Invalid processing_sequence format: must be a positive integer");
        }
        try {
            unsigned long long seq_num = std::stoull(processing_sequence);
            if (seq_num == 0) {
                throw std::invalid_argument("Invalid processing_sequence: must be positive");
            }
        } catch (const std::invalid_argument&) {
            throw;
        } catch (...) {
            throw std::invalid_argument("Invalid processing_sequence format: must be a positive integer");
        }

        // Check for idempotent retry
        for (const auto& committed : committed_) {
            if (committed.event_id == event_id && committed.processing_sequence == processing_sequence) {
                return buildPreparedResult(committed.status, features);
            }
        }

        double max_z = 0.0;
        DetectionStatus status = DetectionStatus::NORMAL;

        if (warmupCount < kWarmupObservations) {
            // S4: Warmup protects baseline from contamination.
            bool has_min_data = true;
            for (size_t i = 0; i < 3; i++) {
                if (baselines[i].size() < kInitMinSamples) {
                    has_min_data = false;
                    break;
                }
            }

            if (has_min_data) {
                status = classify(features, max_z);
                if (status != DetectionStatus::NORMAL) {
                    PreparedResult result = buildPreparedResult(status, features);
                    result.max_z_score = max_z;
                    return result;
                }
            }

            status = DetectionStatus::WARMUP;
            PreparedResult result = buildPreparedResult(status, features);
            result.max_z_score = max_z;

            for (size_t i = 0; i < 8; i++) {
                if (!features.hasFeature(i)) continue;
                double val = features.at(i);
                if (baselines[i].size() >= kInitMinSamples) {
                    val = initialiseClamp(val, baselines[i].mean(), baselines[i].effectiveStandardDeviation(kEpsilon));
                }
                baselines[i].addObservation(val);
            }
            warmupCount++;
            committed_.push_back({event_id, processing_sequence, status});
            return result;
        } else {
            status = classify(features, max_z);
            PreparedResult result = buildPreparedResult(status, features);
            result.max_z_score = max_z;

            if (status == DetectionStatus::NORMAL) {
                for (size_t i = 0; i < 8; i++) {
                    if (!features.hasFeature(i) || !baselines[i].isReady()) continue;
                    baselines[i].addObservation(winsoriseValue(i, features.at(i)));
                }
            }

            committed_.push_back({event_id, processing_sequence, status});
            return result;
        }
    }
};

#endif
