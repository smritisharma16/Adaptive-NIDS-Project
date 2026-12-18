# Changelog

## 2026-12-17 — audit stabilization pass

- Changed rolling standard deviation from sample to population calculation and stopped clamping lower thresholds at zero.
- Made z-score output an absolute deviation magnitude.
- Changed feature evaluation readiness to require that feature's complete rolling window.
- Removed lower-only attack classifications and all-below-mean general-anomaly suppression from the detector.
- Added classify-before-insert winsorization after a feature window is ready.
- Made global warmup progress on every processed observation and retained anomaly classifications during global warmup.
- Changed C++ engine defaults from `k_factor=2.0` and `epsilon=0.001` to `k_factor=3.0` and `epsilon=1.0`.
- Updated rolling baseline expectations to the population deviation and unbounded lower-threshold specification.
- No files were deleted and no dependencies or tests were removed.
- Build/test status and remaining specification gaps are recorded in `docs/test-report.md` and `docs/spec-conformance.md`.

## Compatibility notes

The legacy protocol and the existing `epsilon` field name remain. Renaming that field to `min_variance_floor`, adding drift/snapshot features, removing Critical severity, and migrating backend/frontend consumers are not complete. The exact test and integration status is UNVERIFIED because the available compiler and backend test dependency were unavailable.
