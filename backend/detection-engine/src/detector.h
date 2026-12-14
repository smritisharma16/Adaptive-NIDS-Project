#ifndef DETECTOR_H
#define DETECTOR_H

#include "traffic_features.h"
#include "rolling_baseline.h"
#include <vector>
#include <string>
#include <set>
#include <algorithm>
#include <cctype>
#include <unordered_set>
#include <unordered_map>

enum class DetectionStatus {
    WARMUP,
    NORMAL,
    DDOS_LIKE,
    PORT_SCAN_LIKE,
    GENERAL_ANOMALY
};

// Result of a PREPARE evaluation (non-mutating)
struct PreparedResult {
    DetectionStatus status;
    double mean_packet_rate;
    double mean_connection_rate;
    double mean_port_diversity;
    double stddev_packet_rate;
    double stddev_connection_rate;
    double stddev_port_diversity;
    double upper_threshold_packet_rate;
    double upper_threshold_connection_rate;
    double upper_threshold_port_diversity;
    double lower_threshold_packet_rate;
    double lower_threshold_connection_rate;
    double lower_threshold_port_diversity;
    double z_score_packet_rate;
    double z_score_connection_rate;
    double z_score_port_diversity;
    double max_z_score;
    size_t window_size;
    size_t warmup_count;
    size_t warmup_observations;
    double k_factor;
    double epsilon;
    bool is_warmed_up;
    std::vector<std::string> correlated_features;
    std::string explanation;
};

// Recovery observation (accepted WARMUP/NORMAL only)
// Must include the original accepted detection_status to avoid reclassification
struct RecoveryObservation {
    std::string event_id;
    std::string processing_sequence;
    double packet_rate;
    double connection_rate;
    double port_diversity;
    DetectionStatus detection_status;  // Original status: WARMUP or NORMAL
};

#include <sstream>
#include <iomanip>

class AnomalyDetector {
private:
    std::vector<RollingBaseline> baselines;  // one per feature: packet_rate, connection_rate, port_diversity
    size_t warmupCount;
    size_t kWindowSize;
    size_t kWarmupObservations;
    double kSensitivity;
    double kEpsilon;

    // Pending observation for PREPARE/COMMIT/ABORT protocol
    // Using pointer to avoid TrafficFeatures copy issues (const members)
    struct PendingObservation {
        bool has_pending = false;
        std::string event_id;
        std::string processing_sequence;
        TrafficFeatures* features = nullptr;
        DetectionStatus prepared_status;

        ~PendingObservation() {
            delete features;
        }
    };
    PendingObservation pending_;

    // Track committed observations for idempotency
    // Stores (event_id, processing_sequence) -> status for retry detection
    struct CommittedObservation {
        std::string event_id;
        std::string processing_sequence;
        DetectionStatus status;
    };
    std::vector<CommittedObservation> committed_;

    // Hash for pending ID
    struct PendingId {
        std::string event_id;
        std::string processing_sequence;
        bool operator==(const PendingId& other) const {
            return event_id == other.event_id && processing_sequence == other.processing_sequence;
        }
    };

    // Hash function for PendingId
    struct PendingIdHash {
        std::size_t operator()(const PendingId& id) const {
            return std::hash<std::string>()(id.event_id) ^ (std::hash<std::string>()(id.processing_sequence) << 1);
        }
    };

    std::unordered_set<PendingId, PendingIdHash> pendingIds_;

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

    // Check whether an observation during warmup is an extreme spike that would contaminate the baseline
    bool isWarmupContamination(const TrafficFeatures& features) const {
        const size_t min_seed = std::min<size_t>(5, kWarmupObservations);
        if (baselines[0].size() < min_seed) {
            return false;
        }

        const double k_guard = std::max(kSensitivity * 1.5, 3.5);
        auto isFeatureSpike = [&](size_t idx, double value) -> bool {
            double m = baselines[idx].mean();
            double med = baselines[idx].median();
            double eff_std = baselines[idx].effectiveStandardDeviation(kEpsilon);
            double stat_limit = m + k_guard * eff_std;
            double scale_ref = std::max(med, m);
            return (value > stat_limit) && (scale_ref > 0.0 ? value > scale_ref * 2.5 : value > 100.0);
        };

        return isFeatureSpike(0, features.packetRate()) ||
               isFeatureSpike(1, features.connectionRate()) ||
               isFeatureSpike(2, features.portDiversity());
    }

    DetectionStatus classify(const TrafficFeatures& features) const {
        // Get upper thresholds for each feature using configured kSensitivity and kEpsilon
        double packet_rate_upper = baselines[0].upperThreshold(kSensitivity, kEpsilon);
        double connection_rate_upper = baselines[1].upperThreshold(kSensitivity, kEpsilon);
        double port_diversity_upper = baselines[2].upperThreshold(kSensitivity, kEpsilon);

        bool packet_rate_exceeds = features.packetRate() > packet_rate_upper;
        bool connection_rate_exceeds = features.connectionRate() > connection_rate_upper;
        bool port_diversity_exceeds = features.portDiversity() > port_diversity_upper;

        // Priority order:
        // 1. DDoS-like: packet_rate AND connection_rate exceed
        // 2. Port-scan-like: port_diversity AND connection_rate exceed
        // 3. General anomaly: any feature exceeds
        // 4. Normal: none exceed
        if (packet_rate_exceeds && connection_rate_exceeds) {
            return DetectionStatus::DDOS_LIKE;
        } else if (port_diversity_exceeds && connection_rate_exceeds) {
            return DetectionStatus::PORT_SCAN_LIKE;
        } else if (packet_rate_exceeds || connection_rate_exceeds || port_diversity_exceeds) {
            return DetectionStatus::GENERAL_ANOMALY;
        } else {
            return DetectionStatus::NORMAL;
        }
    }

    // Build PreparedResult from current state
    PreparedResult buildPreparedResult(DetectionStatus status, const TrafficFeatures& features) const {
        PreparedResult result;
        result.status = status;
        bool hasData = baselines[0].size() > 0;

        result.mean_packet_rate = hasData ? baselines[0].mean() : 0.0;
        result.mean_connection_rate = hasData ? baselines[1].mean() : 0.0;
        result.mean_port_diversity = hasData ? baselines[2].mean() : 0.0;

        result.stddev_packet_rate = hasData ? baselines[0].effectiveStandardDeviation(kEpsilon) : 0.0;
        result.stddev_connection_rate = hasData ? baselines[1].effectiveStandardDeviation(kEpsilon) : 0.0;
        result.stddev_port_diversity = hasData ? baselines[2].effectiveStandardDeviation(kEpsilon) : 0.0;

        result.upper_threshold_packet_rate = hasData ? baselines[0].upperThreshold(kSensitivity, kEpsilon) : 0.0;
        result.upper_threshold_connection_rate = hasData ? baselines[1].upperThreshold(kSensitivity, kEpsilon) : 0.0;
        result.upper_threshold_port_diversity = hasData ? baselines[2].upperThreshold(kSensitivity, kEpsilon) : 0.0;

        result.lower_threshold_packet_rate = hasData ? baselines[0].lowerThreshold(kSensitivity, kEpsilon) : 0.0;
        result.lower_threshold_connection_rate = hasData ? baselines[1].lowerThreshold(kSensitivity, kEpsilon) : 0.0;
        result.lower_threshold_port_diversity = hasData ? baselines[2].lowerThreshold(kSensitivity, kEpsilon) : 0.0;

        result.z_score_packet_rate = hasData ? baselines[0].zScore(features.packetRate(), kEpsilon) : 0.0;
        result.z_score_connection_rate = hasData ? baselines[1].zScore(features.connectionRate(), kEpsilon) : 0.0;
        result.z_score_port_diversity = hasData ? baselines[2].zScore(features.portDiversity(), kEpsilon) : 0.0;

        result.max_z_score = std::max({
            std::abs(result.z_score_packet_rate),
            std::abs(result.z_score_connection_rate),
            std::abs(result.z_score_port_diversity)
        });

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
            if (hasData && features.packetRate() > result.upper_threshold_packet_rate) {
                result.correlated_features.push_back("packet_rate");
            }
            if (hasData && features.connectionRate() > result.upper_threshold_connection_rate) {
                result.correlated_features.push_back("connection_rate");
            }
            if (hasData && features.portDiversity() > result.upper_threshold_port_diversity) {
                result.correlated_features.push_back("port_diversity");
            }

            std::ostringstream oss;
            oss << std::fixed << std::setprecision(2);
            if (status == DetectionStatus::DDOS_LIKE) {
                oss << "DDoS-like traffic: packet_rate=" << features.packetRate()
                    << " (threshold " << result.upper_threshold_packet_rate << ", z=" << result.z_score_packet_rate << ")"
                    << " and connection_rate=" << features.connectionRate()
                    << " (threshold " << result.upper_threshold_connection_rate << ", z=" << result.z_score_connection_rate << ")";
            } else if (status == DetectionStatus::PORT_SCAN_LIKE) {
                oss << "Port-scan-like traffic: port_diversity=" << features.portDiversity()
                    << " (threshold " << result.upper_threshold_port_diversity << ", z=" << result.z_score_port_diversity << ")"
                    << " and connection_rate=" << features.connectionRate()
                    << " (threshold " << result.upper_threshold_connection_rate << ", z=" << result.z_score_connection_rate << ")";
            } else {
                oss << "General anomaly detected (max z-score=" << result.max_z_score << ")";
            }
            result.explanation = oss.str();
        }

        return result;
    }

    void clearPending() {
        if (pending_.features) {
            delete pending_.features;
            pending_.features = nullptr;
        }
        pending_.has_pending = false;
        pending_.event_id.clear();
        pending_.processing_sequence.clear();
        pendingIds_.clear();
    }


public:
    explicit AnomalyDetector(double k,
                             size_t window_size = 30,
                             size_t warmup_observations = 30,
                             double epsilon = 0.001)
        : warmupCount(0),
          kWindowSize(window_size),
          kWarmupObservations(warmup_observations),
          kSensitivity(k),
          kEpsilon(epsilon) {
        validateParameters(k, window_size, warmup_observations, epsilon);

        // Initialize three RollingBaseline instances with configured window size
        baselines.emplace_back(kWindowSize);  // packet_rate
        baselines.emplace_back(kWindowSize);  // connection_rate
        baselines.emplace_back(kWindowSize);  // port_diversity
    }

    // Destructor
    ~AnomalyDetector() {
        clearPending();
    }

    // Reconfigure detector parameters dynamically (only when no observation is pending)
    void configure(double k, size_t window_size, size_t warmup_observations, double epsilon) {
        if (pending_.has_pending) {
            throw std::runtime_error("Cannot reconfigure detector while observation is pending");
        }
        validateParameters(k, window_size, warmup_observations, epsilon);

        baselines[0].setWindowSize(window_size);
        baselines[1].setWindowSize(window_size);
        baselines[2].setWindowSize(window_size);

        kSensitivity = k;
        kWindowSize = window_size;
        kWarmupObservations = warmup_observations;
        kEpsilon = epsilon;
    }

    // PREPARE: evaluate against current baseline WITHOUT modifying it
    PreparedResult prepare(const TrafficFeatures& features, const std::string& event_id, const std::string& processing_sequence) {
        if (pending_.has_pending) {
            throw std::runtime_error("Another observation is already pending; must COMMIT or ABORT first");
        }

        DetectionStatus status;
        if (warmupCount < kWarmupObservations) {
            if (isWarmupContamination(features)) {
                // Protect warmup baseline from extreme attack spikes
                status = classify(features);
            } else {
                status = DetectionStatus::WARMUP;
            }
        } else {
            status = classify(features);
        }

        // Store as pending (make a copy of features)
        clearPending();
        pending_.has_pending = true;
        pending_.event_id = event_id;
        pending_.processing_sequence = processing_sequence;
        pending_.features = new TrafficFeatures(features.packetRate(), features.connectionRate(), features.portDiversity());
        pending_.prepared_status = status;
        pendingIds_.insert({event_id, processing_sequence});

        return buildPreparedResult(status, features);
    }

    // COMMIT: apply the pending observation to baselines (only if status is NORMAL or WARMUP)
    // Returns the committed status
    // Idempotent: returns the previously committed status for retry requests
    DetectionStatus commit(const std::string& event_id, const std::string& processing_sequence) {
        // Check for idempotent retry: was this same (event_id, processing_sequence) already committed?
        for (const auto& committed : committed_) {
            if (committed.event_id == event_id && committed.processing_sequence == processing_sequence) {
                // Idempotent retry - return the original status and event_id/sequence
                // The committed observation is already in baseline, no need to re-process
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

        // Apply to baselines only for WARMUP or NORMAL
        if (status == DetectionStatus::WARMUP) {
            baselines[0].addObservation(pending_.features->packetRate());
            baselines[1].addObservation(pending_.features->connectionRate());
            baselines[2].addObservation(pending_.features->portDiversity());
            warmupCount++;
        } else if (status == DetectionStatus::NORMAL) {
            baselines[0].addObservation(pending_.features->packetRate());
            baselines[1].addObservation(pending_.features->connectionRate());
            baselines[2].addObservation(pending_.features->portDiversity());
        }
        // Anomalies are never added to baselines

        // Record this commit for idempotency (retain event_id/processing_sequence for retry)
        committed_.push_back({event_id, processing_sequence, status});

        // Clear pending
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

    // RECOVERY: restore baseline directly from accepted WARMUP/NORMAL observations
    // Does NOT reclassify historical observations - uses their stored detection_status
    // Observations must be in chronological processing_sequence order
    // Returns number of observations successfully loaded
    size_t recover(const std::vector<RecoveryObservation>& observations) {
        // Reset baseline state before validation (fail-safe: no partial state on error)
        baselines[0] = RollingBaseline(kWindowSize);
        baselines[1] = RollingBaseline(kWindowSize);
        baselines[2] = RollingBaseline(kWindowSize);
        warmupCount = 0;
        committed_.clear();
        clearPending();

        if (observations.empty()) {
            return 0;
        }

        // Track seen processing_sequences for duplicate detection
        std::set<std::string> seen_sequences;

        // Validate ALL observations BEFORE applying any
        for (size_t i = 0; i < observations.size(); i++) {
            const auto& obs = observations[i];

            // Validate event_id is not empty
            if (obs.event_id.empty()) {
                throw std::runtime_error("Recovery observation has empty event_id");
            }

            // Validate processing_sequence is not empty
            if (obs.processing_sequence.empty()) {
                throw std::runtime_error("Recovery observation has empty processing_sequence");
            }

            // Validate processing_sequence is a valid positive integer (no partial values)
            const std::string& seq = obs.processing_sequence;
            if (seq.empty() || !std::all_of(seq.begin(), seq.end(), ::isdigit)) {
                throw std::runtime_error("Invalid processing_sequence format: must be a positive integer");
            }
            // Check for overflow
            try {
                size_t seq_num = std::stoull(seq);
                (void)seq_num;  // Just validate it parses
            } catch (...) {
                throw std::runtime_error("Invalid processing_sequence format: must be a positive integer");
            }

            // Check for duplicate processing_sequence
            if (seen_sequences.find(obs.processing_sequence) != seen_sequences.end()) {
                throw std::runtime_error("Duplicate processing_sequence in recovery data: " + obs.processing_sequence);
            }
            seen_sequences.insert(obs.processing_sequence);

            // Validate feature values are finite and non-negative
            if (!std::isfinite(obs.packet_rate) || obs.packet_rate < 0) {
                throw std::runtime_error("Invalid packet_rate in observation with event_id: " + obs.event_id);
            }
            if (!std::isfinite(obs.connection_rate) || obs.connection_rate < 0) {
                throw std::runtime_error("Invalid connection_rate in observation with event_id: " + obs.event_id);
            }
            if (!std::isfinite(obs.port_diversity) || obs.port_diversity < 0) {
                throw std::runtime_error("Invalid port_diversity in observation with event_id: " + obs.event_id);
            }

            // Validate detection_status is a valid enum value
            // Anomaly statuses (DDOS_LIKE, PORT_SCAN_LIKE, GENERAL_ANOMALY) are allowed
            // but will be skipped during loading (not added to baseline)
            bool valid_status = (obs.detection_status == DetectionStatus::WARMUP ||
                                 obs.detection_status == DetectionStatus::NORMAL ||
                                 obs.detection_status == DetectionStatus::DDOS_LIKE ||
                                 obs.detection_status == DetectionStatus::PORT_SCAN_LIKE ||
                                 obs.detection_status == DetectionStatus::GENERAL_ANOMALY);
            if (!valid_status) {
                throw std::runtime_error("Invalid detection_status in observation with event_id: " + obs.event_id);
            }
        }

        // Validate chronological order (processing_sequence must be strictly increasing)
        for (size_t i = 1; i < observations.size(); i++) {
            size_t seq_curr = std::stoull(observations[i].processing_sequence);
            size_t seq_prev = std::stoull(observations[i-1].processing_sequence);
            if (seq_curr <= seq_prev) {
                throw std::runtime_error("Recovery observations must be in strictly increasing processing_sequence order");
            }
        }

        // All validation passed - now load observations directly from historical data
        // No reclassification: use the stored detection_status
        size_t loaded = 0;
        for (const auto& obs : observations) {
            // Direct restoration: only add observations that were WARMUP or NORMAL
            // Anomalies (DDOS_LIKE, PORT_SCAN_LIKE, GENERAL_ANOMALY) are skipped
            if (obs.detection_status == DetectionStatus::WARMUP ||
                obs.detection_status == DetectionStatus::NORMAL) {
                baselines[0].addObservation(obs.packet_rate);
                baselines[1].addObservation(obs.connection_rate);
                baselines[2].addObservation(obs.port_diversity);
                // Count all accepted observations toward warmupCount for recovery
                // This allows the detector to continue processing without additional warmup
                warmupCount++;
                loaded++;
            }
            // Anomalies are skipped (not added to baseline)
        }

        return loaded;
    }

    // Legacy evaluate method for backward compatibility with existing tests
    // This evaluates AND commits in one step (old behavior)
    DetectionStatus evaluate(const TrafficFeatures& features) {
        if (warmupCount < kWarmupObservations) {
            if (isWarmupContamination(features)) {
                return classify(features);
            }
            // During warmup: add to all baselines, return WARMUP
            baselines[0].addObservation(features.packetRate());
            baselines[1].addObservation(features.connectionRate());
            baselines[2].addObservation(features.portDiversity());
            warmupCount++;
            return DetectionStatus::WARMUP;
        }

        // Evaluate classification
        DetectionStatus status = classify(features);

        // If NORMAL, add to baselines; otherwise exclude anomalous observation
        if (status == DetectionStatus::NORMAL) {
            baselines[0].addObservation(features.packetRate());
            baselines[1].addObservation(features.connectionRate());
            baselines[2].addObservation(features.portDiversity());
        }

        // Note: anomalous observations are never added to baselines (they're excluded)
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

    // Accessors for testing baseline exclusion
    const RollingBaseline& baselinePacketRate() const {
        return baselines[0];
    }
    const RollingBaseline& baselineConnectionRate() const {
        return baselines[1];
    }
    const RollingBaseline& baselinePortDiversity() const {
        return baselines[2];
    }
};

#endif