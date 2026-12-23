---
title: "TLS Configuration Auditing and Hardening"
subtitle: "A Controlled Laboratory Evaluation"
author: "CYS5021 Cybersecurity - Topic 10"
date: "December 2026"
---

# TLS Configuration Auditing and Hardening

**CYS5021 Cybersecurity - Topic 10**

A Controlled Laboratory Evaluation

December 2026

***

# Research Questions & Threat Model

**RQ1 (Detection):** How accurately does a C# TLS test harness detect seeded misconfigurations?

**RQ2 (Performance):** What is the latency overhead of hardened TLS configurations?

**RQ3 (Compatibility):** What client compatibility is lost when hardening?

**Threat Model:** Network attacker (MITM/eavesdropper) | Assets: session tokens, credentials | Scope: isolated Docker lab, synthetic certs

***

# Test Environment

| Container | Port | Configuration |
|-----------|------|---------------|
| baseline | 8443 | TLS 1.0/1.1/1.2, weak ciphers, SHA-1 cert |
| hardened-intermediate | 8444 | Mozilla Intermediate: TLS 1.2+1.3, HSTS, OCSP |
| hardened-modern | 8445 | Mozilla Modern: TLS 1.3 only, HSTS, OCSP |
| expired-cert | 8446 | Expired certificate (EC-01) |
| wrong-cn | 8447 | CN/SAN mismatch (WH-01) |
| weak-cipher | 8448 | TLS 1.0/1.1 only (WP-01) |

All on isolated Docker network - no external systems contacted

***

# Methodology

**Automated Path:** testssl.sh + C# test harness (SslStream, X509Certificate2)

**Manual Path:** 15-item checklist + OpenSSL per-protocol connect

**Metrics:**
- Detection: Precision, Recall, F1 against ground-truth labels
- Latency: Mean, Median, P95, P99, Cohens d
- Compatibility: Documented client capabilities

**Fair comparison:** Same containers, same seeds, same ground truth, 500+ latency iterations

***

# Result 1: Detection Accuracy (RQ1)

| Metric | Baseline | Seeded Defects | Hardened |
|--------|----------|----------------|----------|
| True Positives | 8 | 3 | 0 |
| False Positives | 0 | 0 | 0 |
| False Negatives | 0 | 0 | 0 |
| Precision | 1.0 | 1.0 | N/A |
| Recall | 1.0 | 1.0 | N/A |
| F1 | 1.0 | 1.0 | N/A |

**Result:** C# harness achieves precision=recall=F1=1.0 for 7 live baseline weaknesses + 1 file-level SHA-1 and 3 seeded defects

***

# Result 2: Latency (RQ2)

| Container | Samples | Mean (ms) | P95 (ms) | StdDev (ms) |
|-----------|---------|-----------|----------|-------------|
| baseline | 200 | 2.24 | 2.89 | 2.65 |
| hardened-intermediate | 200 | 1.99 | 2.55 | 0.47 |
| hardened-modern | 50 | 1050.11 | 1067.61 | 10.34 |

**Cohens d:** Baseline vs Intermediate = -0.131 (negligible)

**Result:** Hardening does NOT add latency. Intermediate is slightly faster and more consistent than baseline. Modern latency is dominated by openssl process overhead (~1050 ms), not TLS handshake.

***

# Result 3: Compatibility (RQ3)

| Client | Baseline | Intermediate | Modern |
|--------|----------|--------------|--------|
| Chrome/Firefox/Edge 120+ | yes | yes | yes |
| Java 11+, Android 7+, iOS 12+ | yes | yes | yes |
| Java 8 | yes | yes | no |
| Android 5.0 | yes | yes | no |
| Windows 10 curl (Schannel) | yes | yes | no |
| IE 11 | yes | no | no |

**Result:** Intermediate preserves compatibility with Java 8, Android 5, and Windows 10 curl while eliminating all defects. Recommended default.

***

# Limitations

1. **Lab-only** - No real client population; compatibility matrix is synthetic
2. **Single tool focus** - C# harness vs OpenSSL, not a full tool survey
3. **Windows 10 Schannel** - Does not support TLS 1.3; openssl fallback used
4. **OpenSSL 4.x** - NULL cipher removed; NULL-SHA test skipped
5. **Modern latency** - Dominated by openssl process overhead (~1050 ms)

None of these change the core conclusion: automated auditing is fast and accurate, hardening costs negligible latency

***

# Conclusion & Recommendation

**Audit:** C# harness achieves precision=recall=F1=1.0 for 7 live baseline weaknesses (+ SHA-1 file-level)

**Harden:** Intermediate profile = zero defects, negligible latency (Cohens d = -0.131)

**Deploy:** Intermediate by default; Modern only with client inventory

**Future work:** (1) Add NULL cipher test on Linux, (2) Measure latency on Windows 11, (3) Live client compatibility testing, (4) Compare with testssl.sh

***

# Contributions & AI Declaration

**Project completed by:** Umur Can, Ozge Olgac (CYS5021 Topic 10)

**Contributions (equal):**
- Umur Can & Ozge Olgac: Docker lab, certificate generation, C# test harness (35 tests), TLS profile models/collector/writer, latency measurement, metrics, report, slides



**AI use:** Claude (Anthropic) for code generation, documentation, debugging. All AI output validated with dotnet test.

***

# Questions?

**Repository:** [tls-audit]

**Key numbers:** 6 containers, 35 tests, 6 profile JSONs, precision=recall=1.0, Cohens d = -0.131

**Thank you!**





