# SafeShield - Privacy-First Security Assistant

SafeShield is a privacy-focused security and threat intelligence assistant for Android devices. Its primary design goal is to analyze local content (such as messages, URLs, download requests, and screen context) completely offline, allowing users to identify phishing, scam, spam, and malicious inputs without sending any data to external servers.

> **Disclaimer:** This is a legitimate defensive cybersecurity project prototype (proof-of-concept). It does not claim to be a full antivirus and does not contain virus-scanning engines in this phase. All scan checks are rule-based and run entirely local to the device.

---

## Architecture & Package Structure

SafeShield is structured modularly so that new detectors, databases, or UI modules can be added in future phases without major refactoring.

```
com.example.safeshield
│
├── model/
│   ├── RiskLevel.java        - Risk categories: SAFE, SUSPICIOUS, DANGEROUS.
│   └── SecurityResult.java   - Reusable threat event model (score, reason, timestamp, module source).
│
├── detector/
│   ├── ThreatDetector.java   - Common interface for all scanner modules.
│   ├── SpamDetector.java     - Scans text for spam keywords.
│   ├── PhishingDetector.java - Scans URLs and text for phishing indicators.
│   └── RuleBasedDetector.java- Coordinator module aggregating sub-detector outputs.
│
├── security/
│   └── SecurityManager.java  - Manages protection state, events history, and dashboard coordination.
│
├── privacy/
│   └── PrivacyManager.java   - Sanitizes and scrubs personal content from system logs and models.
│
├── utils/
│   └── InputValidator.java   - Protects the engine from buffer overflows or invalid input vectors.
│
└── ui/
    └── MainActivity.java     - Controls the dashboard UI (rendering metrics, handling toggle/scans).
```

---

## Privacy-First Security Guidelines

SafeShield implements strict privacy rules to ensure it never functions as spyware:
1. **Zero External Data Upload:** All scans are performed locally. No database query or analyzed string is uploaded to cloud servers.
2. **Scrubbing Raw Scanned Content:** Scanned message strings are discarded immediately after analysis. The result models (`SecurityResult`) and dashboards log only the risk tier, the general matching category (e.g., "[PhishingDetector] Suspicious URL layout"), and timestamps.
3. **No Screen/Accessibility Monitoring in Phase 1:** To maintain trust, sensitive permissions are omitted in this MVP.
4. **Local Data Only:** Temporary memory arrays and lists are cleared and garbage-collected quickly.

---

## Security Best Practices (Secure Coding)

- **Input Constraints:** All inputs undergo length check (capped at 10,000 characters) and null checks in `InputValidator` to mitigate DoS (Denial of Service) attacks or out-of-memory errors.
- **Robust Exception Handling:** Exceptions in the threat engine fail safely (reverting to `SAFE` status, `0` risk score) and report generic reasons to avoid logging program stack traces.
- **No Hard-coded Secrets:** SafeShield relies entirely on offline regex rules, eliminating API key leak vectors.

---

## How to Build and Run the Project

### Running in Android Studio
1. Open Android Studio.
2. Choose **File** -> **Open** and select the `SafeShield` project folder.
3. Android Studio will automatically resolve Gradle configurations using the provided Gradle files.
4. Run the app on an Android Emulator or connected physical device (API Level 26+ required).

### Running Local Verification Tests (Command Line)
Since this environment does not have the Android SDK, we provide a custom verification script to compile and run tests for all core business logic (excluding the Android UI):
1. Open PowerShell in the project directory.
2. Run the command:
   ```powershell
   .\run_local_tests.ps1
   ```
3. This compiles the core security engine package structures and runs our test runner suite.

---

## Future Modules (Phase 2 Roadmap)
- **Screen Content Analysis:** Integrates Android Accessibility / MediaProjection APIs to monitor screen content only with explicit user permission and a permanent persistent status indicator.
- **Web Content Filtering:** Custom URL interception to detect live scam links.
- **Download Safety Analysis:** Checking local download folder modifications against scam hashes.
- **Risk Score Aggregator:** Advanced algorithm calculating real-time hazard ratings based on multi-source signals.
- **Local SQLite Database:** Storing metadata (no scanned text) of safety alerts persistently.
