#ifndef ROLLING_BASELINE_H
#define ROLLING_BASELINE_H

#include <vector>
#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <limits>

class RollingBaseline {
private:
    std::vector<double> values;
    size_t window_size;

    // Single-pass Welford accumulator over the current rolling window
    // Avoids catastrophic cancellation while supporting sliding-window eviction
    void computeWelford(double& out_mean, double& out_m2) const {
        out_mean = 0.0;
        out_m2 = 0.0;
        for (size_t i = 0; i < values.size(); i++) {
            double x = values[i];
            double delta = x - out_mean;
            out_mean += delta / static_cast<double>(i + 1);
            double delta2 = x - out_mean;
            out_m2 += delta * delta2;
        }
    }

public:
    // Default constructor for use in std::array
    RollingBaseline() : window_size(60) {}

    explicit RollingBaseline(size_t window)
        : window_size(window) {
        if (window_size == 0) {
            throw std::invalid_argument("Window size must be greater than zero");
        }
    }

    void addObservation(double value) {
        if (!std::isfinite(value) || value < 0) {
            throw std::invalid_argument("Observation must be finite and non-negative");
        }

        values.push_back(value);

        while (values.size() > window_size) {
            values.erase(values.begin());
        }
    }

    void setWindowSize(size_t new_window) {
        if (new_window == 0) {
            throw std::invalid_argument("Window size must be greater than zero");
        }
        window_size = new_window;
        while (values.size() > window_size) {
            values.erase(values.begin());
        }
    }

    size_t windowSize() const {
        return window_size;
    }

    size_t size() const {
        return values.size();
    }

    bool isReady() const {
        return values.size() == window_size;
    }

    double mean() const {
        if (values.empty()) {
            throw std::runtime_error("No observations available");
        }

        double m = 0.0;
        double m2 = 0.0;
        computeWelford(m, m2);
        return m;
    }

    double standardDeviation() const {
        if (values.size() < 2) {
            return 0.0;
        }

        double m = 0.0;
        double m2 = 0.0;
        computeWelford(m, m2);
        // S1: Population standard deviation uses N, not N - 1.
        return std::sqrt(m2 / static_cast<double>(values.size()));
    }

    double effectiveStandardDeviation(double epsilon) const {
        if (!std::isfinite(epsilon) || epsilon < 0) {
            throw std::invalid_argument("epsilon must be finite and non-negative");
        }
        return std::max(standardDeviation(), epsilon);
    }

    double upperThreshold(double k) const {
        return upperThreshold(k, 0.0);
    }

    double upperThreshold(double k, double epsilon) const {
        if (!std::isfinite(k) || k < 0) {
            throw std::invalid_argument("k must be finite and non-negative");
        }
        return mean() + k * effectiveStandardDeviation(epsilon);
    }

    double lowerThreshold(double k) const {
        return lowerThreshold(k, 0.0);
    }

    double lowerThreshold(double k, double epsilon) const {
        if (!std::isfinite(k) || k < 0) {
            throw std::invalid_argument("k must be finite and non-negative");
        }
        double threshold = mean() - k * effectiveStandardDeviation(epsilon);
        // S3: Keep the symmetric lower threshold; negative values remain meaningful.
        return threshold;
    }

    double zScore(double value, double epsilon) const {
        if (values.empty()) {
            return 0.0;
        }
        double denom = effectiveStandardDeviation(epsilon);
        if (denom <= 0.0) {
            return 0.0;
        }
        // S2: The detector's anomaly magnitude is the absolute standardized distance.
        return std::abs(value - mean()) / denom;
    }

    double median() const {
        if (values.empty()) {
            throw std::runtime_error("No observations available");
        }
        std::vector<double> sorted = values;
        std::sort(sorted.begin(), sorted.end());
        size_t n = sorted.size();
        if (n % 2 == 1) {
            return sorted[n / 2];
        }
        return 0.5 * (sorted[n / 2 - 1] + sorted[n / 2]);
    }

    // Getters for snapshot/restore functionality
    const std::vector<double>& getValues() const { return values; }
    double getM2() const {
        double m = 0.0;
        double m2 = 0.0;
        computeWelford(m, m2);
        return m2;
    }
    size_t getCount() const { return values.size(); }
    size_t getWindowSize() const { return window_size; }
};

#endif
