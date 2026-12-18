# Test report (audit snapshot)

Date: 2026-12-17

Environment: Windows PowerShell, Node.js 26.13.1. The bundled MinGW compiler was present but could not start due to an Illegal System DLL Relocation error. Backend dependencies in the extracted project were incomplete.

## Commands attempted

| Command | Result | Exit / evidence |
|---|---|---|
| `g++ -std=c++14 -Wall -Wextra -O2 -Isrc -o tests/test_detector.exe tests/test_detector.cpp` | Could not start compiler | Exit 1. PowerShell reported `Illegal System DLL Relocation`; no compilation or test execution occurred. |
| `npm.cmd test -- --runInBand` (backend) | Failed before Jest startup | Exit 1. Node reported missing `backend/node_modules/jest/bin/jest.js`; 0 suites/tests ran. |
| `node --check backend/src/index.js` | Passed syntax check | Exit 0; no output. |
| `node --check backend/src/controllers/engineController.js` | Passed syntax check | Exit 0; no output. |

No benchmark, rate, adaptation, detection-delay, or seed results were generated. Existing `.exe`, `dist`, and `coverage` artifacts in the archive are not treated as evidence because their build provenance and relation to the edited source could not be established.

The live Desktop project differed from the supplied ZIP: its detector already had a `process()` API and adaptation-mode constructor references. The live detector was staged and the API preserved during edits. The reported observation-six warmup failure was not reproduced, so no root cause is claimed.

## Changes awaiting verification

- Population standard deviation and symmetric thresholds in the rolling baseline.
- Per-feature full-window readiness, simplified correlation rules, winsorized insertion, and global warmup progression in the C++ detector.
- Updated baseline formula expectations.

Re-run the project Makefile test target with a working C++14 compiler and install dependencies from the lockfile before reporting results.
