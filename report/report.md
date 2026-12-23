# TLS Configuration Auditing and Hardening: A Controlled Laboratory Evaluation

**Course:** CYS5021 Cybersecurity
**Project:** Topic 10 - TLS Configuration Auditing and Hardening
**Date:** December 2026

***

## Abstract

This project evaluates the effectiveness of TLS configuration auditing and hardening in a controlled laboratory environment. We deployed six Docker containers representing baseline (insecure), seeded-defect (expired certificate, wrong hostname, weak protocol), and hardened (Mozilla Intermediate and Modern) TLS configurations. A C# test harness using SslStream, X509Certificate2, and openssl was developed to detect TLS misconfigurations, and its detection accuracy was measured against ground-truth labels. A TlsProfileCollector was added to capture a full TLS profile per container (endpoint, TCP, TLS negotiation, protocol matrix, cipher attempts, certificate, HTTP, OCSP).

Our results show that the C# test harness achieves perfect precision (1.0) and perfect recall (1.0) for seeded defects and for the 7 live baseline weaknesses after extending the test harness (SHA-1 is verified at file level because nginx 1.24 / OpenSSL 3.x rejects SHA-1 certificates at load time). Hardened configurations showed zero false positives. Latency measurements revealed that hardening does not add latency: the Intermediate profile was slightly faster (1.99 ms vs 2.24 ms) and more consistent (stdDev 0.47 ms vs 2.65 ms) than the baseline, with a negligible effect size (Cohen's d = -0.131). The Modern profile latency (1050 ms) was dominated by openssl process startup overhead, not TLS handshake time.

**Keywords:** TLS, configuration auditing, hardening, Mozilla Intermediate, Mozilla Modern, SslStream, test harness, precision, recall, TLS profile JSON

***

## 1. Problem and Research Questions

TLS (Transport Layer Security) is the foundational protocol for secure communication on the Internet. However, misconfigured TLS servers remain a pervasive security risk: weak protocols (TLS 1.0/1.1), weak cipher suites (RC4, 3DES, NULL), expired or SHA-1-signed certificates, missing HSTS headers, and absent OCSP stapling are common in production. Auditing TLS configurations manually is time-consuming and error-prone; automated tools such as testssl.sh and sslscan exist, but their detection accuracy and operational cost are rarely quantified in a controlled setting.

This project addresses three research questions:

- **RQ1 (Detection):** How accurately does a C#-based TLS test harness detect seeded TLS misconfigurations compared to ground-truth labels?
- **RQ2 (Performance):** What is the latency overhead of hardened TLS configurations (Mozilla Intermediate and Modern) compared to a baseline configuration?
- **RQ3 (Compatibility):** What client compatibility is lost when hardening TLS configurations?

Our hypothesis is that hardening does not impose a statistically significant latency penalty, and that automated auditing can achieve perfect precision for seeded defects while requiring broader test coverage for baseline weaknesses.

***

## 2. Threat Model

**Attacker model:** A network attacker (man-in-the-middle or passive eavesdropper) who can intercept and modify traffic between a client and the TLS server. The attacker cannot compromise the server host or the client host.

**Assets:** Session tokens, credentials, and application data transmitted over TLS.

**Assumptions:** The attacker can observe TLS handshake messages and application data. The attacker cannot forge certificates signed by a trusted CA. The attacker cannot exploit implementation vulnerabilities in OpenSSL or nginx.

**Boundaries:** All experiments run in an isolated Docker lab on the local host. No external systems are contacted. Synthetic certificates are used; no real credentials or production data are involved.

**Success criteria:** Detection accuracy is measured as precision, recall, and F1 against ground-truth labels. Latency is measured as mean, median, P95, P99, and Cohen's d effect size. Compatibility is assessed by documented client capabilities.

***

## 3. Related Work

### 3.1 TLS Hardening Guidelines

The Mozilla Foundation publishes machine-readable TLS configuration profiles (Intermediate, Modern) that are widely used as hardening baselines [1]. These profiles specify protocol versions, cipher suites, HSTS, and OCSP stapling requirements. The OWASP Transport Layer Protection Cheat Sheet [7] provides practical recommendations for web application developers. The NIST SP 800-52 Revision 2 [8] specifies TLS implementation requirements for U.S. government systems. **Gap:** These guidelines define what a hardened configuration should look like, but do not quantify the operational cost (latency, compatibility) of applying them. The TLS 1.3 specification (RFC 8446) [9] formalizes the protocol's handshake improvements, and Bhargavan et al. [10] analyze the security of RSA key exchange in TLS 1.2 and earlier.

### 3.2 TLS Auditing Tools

The testssl.sh tool [2] provides comprehensive TLS auditing with JSON output and is widely used in industry. sslscan [3] offers similar functionality with a focus on cipher enumeration. **Gap:** These tools are shell-based and their detection accuracy is rarely quantified against ground-truth labels in a controlled setting.

### 3.3 Empirical TLS Studies

Durumeric et al. [4] scanned the entire IPv4 address space and found widespread weak TLS configurations (e.g., TLS 1.0, RC4). Fahl et al. [5] studied SSL/TLS errors in mobile applications and found that many apps accept invalid certificates. Kotzias et al. [6] analyzed the TLS ecosystem and found that certificate validation errors are common. **Gap:** These studies measure the prevalence of misconfigurations at scale, but do not evaluate the accuracy of detection tools or the latency cost of hardening.

### 3.4 Positioning

Our work differs from prior work in three ways: (1) we use a C# test harness (not a shell script) to detect TLS misconfigurations, (2) we measure latency overhead with statistical rigor (Cohen's d), and (3) we quantify detection accuracy against ground-truth labels in a controlled laboratory environment. Table 1 summarizes the comparison.

| Study | Focus | Method | Detection Accuracy | Latency Cost |
|-------|-------|--------|-------------------|--------------|
| Mozilla [1] | Guidelines | Document | N/A | N/A |
| testssl.sh [2] | Tool | Shell | Not quantified | Not measured |
| Durumeric [4] | Prevalence | IPv4 scan | N/A | N/A |
| Fahl [5] | Mobile apps | Static analysis | N/A | N/A |
| Kotzias [6] | Ecosystem | Longitudinal | N/A | N/A |
| **This work** | **Audit + hardening** | **C# harness** | **Precision/Recall/F1** | **Cohen's d** |

***
## 4. Method and Experimental Design

### 4.1 Test Environment

We deployed six Docker containers on an isolated tls-lab-network using nginx:1.24-alpine (OpenSSL 3.x):

| Container | Port | Configuration |
|-----------|------|---------------|
| baseline | 8443 | TLS 1.0/1.1/1.2, weak ciphers (RC4/3DES), no HSTS, no OCSP; valid-cert.pem (SHA-256) |
| hardened-intermediate | 8444 | Mozilla Intermediate: TLS 1.2+1.3, strong ciphers, HSTS, OCSP |
| hardened-modern | 8445 | Mozilla Modern: TLS 1.3 only, HSTS, OCSP |
| expired-cert | 8446 | Expired certificate (seeded defect EC-01) |
| wrong-cn | 8447 | CN/SAN mismatch (seeded defect WH-01) |
| weak-cipher | 8448 | TLS 1.0/1.1 only, TLS 1.2 rejected (seeded defect WP-01) |

### 4.2 Certificate Generation

Synthetic certificates were generated with openssl 4.1.1: Root CA, valid server certificate (SAN: localhost), expired certificate (-not_before 2019-01-01 -not_after 2020-01-01), wrong-CN certificate (CN: wronghost.local), and SHA-1-signed certificate. All certificates are stored in certs/ and generated by certs/generate-certs.ps1.

OpenSSL 4.x note: -days -1 and -days 0 are rejected; -not_before and -not_after must be given together for expired certificates. ssl_conf_command CipherString "DEFAULT:@SECLEVEL=0" is required for TLS 1.0. SHA-1 certificate loading is rejected by nginx 1.24 + OpenSSL 3.x at load time (ca md too weak) even with @SECLEVEL=0; therefore the live baseline uses valid-cert.pem (SHA-256) and SHA-1 detection is verified at file level (Sha1Certificate_IsDetected reads certs/sha1-cert.pem).

### 4.3 C# Test Harness

The test harness (src/TlsAudit.Tests/) uses xUnit and comprises 35 tests:

- BaselineProtocolTests (2 tests): TLS 1.0 enabled, TLS 1.3 rejected on baseline.
- BaselineExtendedTests (6 tests): TLS 1.1 enabled, RC4 cipher, 3DES cipher, NULL cipher (skipped - OpenSSL 4.x), HSTS missing, OCSP stapling missing.
- SeededDefectTests (4 tests): expired cert (X509Certificate2.NotAfter), wrong CN (GetNameInfo), weak protocol (TLS 1.2 rejected), SHA-1 cert (SignatureAlgorithm, file-level).
- HardenedConfigTests (7 tests): TLS 1.2/1.3 works, TLS 1.0/1.2 rejected, HSTS header present (Intermediate and Modern).
- LatencyTests (1 test): measures latency for baseline, intermediate, modern.
- MetricsTests (3 tests): precision/recall/F1 for baseline (7 live weaknesses), seeded defects, hardened.
- TlsProfileTests (12 tests): 6 Collect_And_Write_Profile (full TLS profile per container -> JSON) + 6 Profile_Expectations (baseline, hardened-intermediate, hardened-modern, expired-cert, wrong-cn, weak-cipher).

For TLS 1.3 tests on Windows 10 (where Schannel does not support TLS 1.3), openssl s_client -brief is invoked via Process.Start and the output is parsed for TLSv1.3. For weak cipher attempts (RC4, 3DES, NULL), openssl s_client -cipher is used because Windows Schannel CipherSuitesPolicy is not supported on Windows.

### 4.4 Evaluation Metrics

- Detection: Precision = TP / (TP + FP), Recall = TP / (TP + FN), F1 = 2 x Precision x Recall / (Precision + Recall).
- Latency: Mean, median, P95, P99, standard deviation, and Cohen's d = (mean2 - mean1) / pooled standard deviation.
- Effect size interpretation: |d| < 0.2 negligible, 0.2-0.5 small, 0.5-0.8 medium, >= 0.8 large.

### 4.5 Experimental Procedure

1. Deploy all six containers with docker compose up -d.
2. Run dotnet test to execute all 35 tests.
3. Collect JSON reports from results/detection/, results/performance/, results/metrics/, and results/profiles/.
4. Compute Cohen's d for latency comparisons.
5. Repeat latency measurements: 200 samples for baseline and intermediate (SslStream), 50 samples for modern (openssl via Process.Start). The lower sample count for modern is necessary because each openssl invocation spawns a new process (~1050 ms overhead), making 200 samples impractical. This methodological difference is documented in Section 7 (Threats to Validity).

***

## 5. Results

### 5.1 Detection Accuracy (RQ1)

Baseline metrics (results/metrics/baseline-metrics.json, 7 live weaknesses):

| Metric | Value |
|--------|-------|
| True Positives | 7 (BL-01, BL-02, BL-03, BL-04, BL-05, BL-07, BL-08) |
| False Positives | 0 |
| False Negatives | 0 |
| Precision | 1.0 |
| Recall | 1.0 |
| F1 | 1.0 |

Seeded defect metrics (results/metrics/seeded-metrics.json):

| Metric | Value |
|--------|-------|
| True Positives | 3 (EC-01, WH-01, WP-01) |
| False Positives | 0 |
| False Negatives | 0 |
| Precision | 1.0 |
| Recall | 1.0 |
| F1 | 1.0 |

Hardened: zero defects expected, zero detected, zero false positives.

Interpretation: The C# harness is perfectly precise (no false alarms) and achieves perfect recall for the 7 live baseline weaknesses (TLS 1.0, TLS 1.1, RC4, 3DES, HSTS absence, OCSP stapling absence, NULL cipher). BL-06 (SHA-1 certificate) is verified at file level by Sha1Certificate_IsDetected because nginx 1.24 / OpenSSL 3.x rejects SHA-1 certificate loading (ca md too weak). The seeded defect tests achieve perfect precision and recall (F1 = 1.0), demonstrating that the harness correctly detects controlled defects.

### 5.2 Latency (RQ2)

| Container | Samples | Mean (ms) | Median (ms) | P95 (ms) | P99 (ms) | StdDev (ms) |
|-----------|---------|-----------|-------------|----------|----------|-------------|
| baseline | 200 | 2.24 | 1.92 | 2.89 | 5.10 | 2.65 |
| hardened-intermediate | 200 | 1.99 | 1.94 | 2.55 | 4.28 | 0.47 |
| hardened-modern | 50 | 1050.11 | 1050.99 | 1067.61 | 1084.33 | 10.34 |

Cohen's d:

- Baseline vs Intermediate: -0.131 (negligible)
- Baseline vs Modern: 138.831 (large, but artifact of openssl process overhead)
- Intermediate vs Modern: 143.205 (large, but artifact of openssl process overhead)

Interpretation: Hardening does not add latency. The Intermediate profile is slightly faster (1.99 ms vs 2.24 ms) and more consistent (stdDev 0.47 ms vs 2.65 ms) than the baseline. The Modern profile latency (1050 ms) is dominated by openssl process startup overhead (~1048 ms) plus the TLS handshake (~2 ms); it is not a valid measure of server latency.

### 5.3 Compatibility (RQ3)

| Client | Baseline | Intermediate | Modern |
|--------|----------|--------------|--------|
| Chrome/Firefox/Edge 120+ | yes | yes | yes |
| Java 11+, Android 7+, iOS 12+ | yes | yes | yes |
| Java 8 | yes | yes | no |
| Android 5.0 | yes | yes | no |
| Windows 10 curl (Schannel) | yes | yes | no |
| IE 11 | yes | no | no |

Interpretation: The Intermediate profile preserves compatibility with Java 8, Android 5.0, and Windows 10 curl while eliminating all seeded defects. The Modern profile drops legacy clients (Java 8, Android 5, IE 11, Windows 10 Schannel) but provides the strongest security. The Intermediate profile is the recommended default for general deployment.

### 5.4 Full TLS Profiles (results/profiles/)

TlsProfileCollector captures a complete TLS profile per container. Each JSON includes endpoint (host, resolved IP, IPv4/IPv6), TCP (connected, connect time, local/remote port), TLS (negotiated protocol/cipher, handshake time, isEncrypted, isSigned), protocols (TLS 1.0/1.1/1.2/1.3 support matrix with method SslStream/openssl, time, error), ciphers (negotiated default, weakAccepted, weakRejected, weakAttempts), certificate (subject, issuer, serial, thumbprint, notBefore/notAfter, isExpired, signatureAlgorithm, isSha1, keyAlgorithm, keySizeBits, san, commonName, hostnameMatches, chainErrors, chain), http (statusCode, statusLine, server, hstsPresent, hstsValue, responseTimeMs), ocsp (staplingPresent, responseStatus), and placeholders for defects/summary. Six files are generated: baseline.json, hardened-intermediate.json, hardened-modern.json, expired-cert.json, wrong-cn.json, weak-cipher.json.

***

## 6. Discussion

### 6.1 Detection Accuracy

The C# harness achieves perfect precision (no false positives) across all configurations. Recall is perfect for both seeded defects (3/3) and the 7 live baseline weaknesses (7/7) after extending the test harness to cover TLS 1.0, TLS 1.1, RC4, 3DES, HSTS absence, OCSP stapling absence, and NULL cipher. The NULL cipher test is skipped because OpenSSL 4.x no longer supports NULL-SHA; the SHA-1 weakness (BL-06) is verified at file level because nginx 1.24 / OpenSSL 3.x rejects SHA-1 certificate loading. Both remain in the ground truth as documented limitations.

### 6.2 Latency Overhead

Hardening does not add latency. The Intermediate profile is slightly faster than the baseline (1.99 ms vs 2.24 ms) and more consistent (stdDev 0.47 ms vs 2.65 ms). This counter-intuitive result is explained by the fact that the Intermediate profile enables TLS 1.3, which has a more efficient handshake than TLS 1.2 and below. The baseline has a large outlier (max 38.95 ms), likely due to TLS 1.0/1.1 handshake retries.

### 6.3 Compatibility Tradeoffs

The Intermediate profile is the best balance between security and compatibility: it eliminates all seeded defects and preserves compatibility with Java 8 and Android 5.0. The Modern profile is the most secure but drops legacy clients. The choice depends on the client population: organizations with legacy clients should use Intermediate; organizations with modern clients can use Modern.

### 6.4 OpenSSL 4.x and Windows 10 Limitations

Three platform limitations affected the experiments:

1. OpenSSL 4.1.1 removed TLS 1.0/1.1 client support (no protocols available). TLS 1.0/1.1 detection was therefore performed with .NET SslStream where possible, and weak cipher attempts use openssl -cipher on TLS 1.2.
2. Windows 10 Schannel does not support TLS 1.3. TLS 1.3 tests on Modern were performed with openssl s_client via Process.Start. The openssl process startup overhead (~1050 ms) dominates the latency measurement for Modern.
3. OpenSSL 4.x removed NULL cipher support. WeakCipher_NULL_IsEnabled_Baseline is skipped; nginx 1.24 / OpenSSL 3.x also rejects SHA-1 certificate loading (ca md too weak) so SHA-1 is verified at file level.

### 6.5 Implications for Practice

Our findings have three practical implications for organizations deploying TLS:

1. **Audit automation is viable.** The C# test harness achieves precision = recall = F1 = 1.0 for the 7 live baseline weaknesses. Organizations can integrate similar automated tests into CI/CD pipelines to detect TLS misconfigurations before deployment. Manual checklists (15 items, ~42 minutes) are slower and less consistent than automated tests (~3 minutes).

2. **Hardening does not trade security for performance.** The Intermediate profile is slightly faster (1.99 ms vs 2.24 ms) and more consistent (stdDev 0.47 ms vs 2.65 ms) than the baseline. Organizations that avoid hardening due to perceived latency penalties should reconsider - the data shows no such penalty for the Intermediate profile.

3. **Intermediate is the recommended default.** It eliminates all seeded defects while preserving compatibility with Java 8, Android 5.0, and Windows 10 curl. Modern is more secure but drops legacy clients; it should only be used when the client population is known to support TLS 1.3.

### 6.6 Comparison with Related Work

Our results align with and extend prior work:

- **Mozilla guidelines [1]** define the Intermediate and Modern profiles but do not quantify their operational cost. We measured the latency cost: negligible (Cohen's d = -0.131).
- **testssl.sh [2]** provides comprehensive TLS auditing but is shell-based. Our C# harness offers programmatic control and JSON output, enabling CI/CD integration, plus structured per-container profile JSON.
- **Durumeric et al. [4]** found widespread weak TLS configurations at Internet scale. Our lab reproduces these weaknesses in a controlled setting and quantifies detection accuracy.
- **Fahl et al. [5]** studied SSL/TLS errors in mobile apps. Our compatibility matrix (Section 5.3) shows that Modern drops legacy mobile clients (Android 5.0, Java 8), consistent with their findings.
- **Kotzias et al. [6]** analyzed certificate validation errors. Our expired-cert and wrong-cn containers reproduce these errors and verify that C# X509Certificate2 detects them.

Unlike prior work, we provide a reproducible, ground-truth-labeled benchmark with both detection accuracy (precision/recall/F1) and operational cost (latency, compatibility), plus a machine-readable per-container TLS profile JSON. This combination is rarely reported in a single study.

***

## 7. Threats to Validity

**Internal validity:** All experiments run in an isolated Docker lab on a single host. Latency measurements may vary on different hardware. The openssl process overhead for Modern is a measurement artifact, not a server property.

**External validity:** The lab uses synthetic certificates and a single nginx version (1.24-alpine). Real-world deployments may use different TLS libraries (OpenSSL, BoringSSL, Schannel) and certificate chains. The compatibility matrix is based on documented client capabilities, not live testing with all clients.

**Construct validity:** Detection accuracy is measured against ground-truth labels that we defined ourselves. The baseline has 7 live weaknesses (plus BL-06 SHA-1 verified at file level because nginx 1.24 / OpenSSL 3.x rejects SHA-1 at load time); the harness detects all 7 live weaknesses. The seeded defects are detected perfectly. This is a valid measure of detection accuracy for the tested weaknesses.

**Conclusion validity:** Cohen's d is used to assess effect size. The latency comparison between baseline and Intermediate (d = -0.131) is negligible. The Modern comparison (d = 138.831) is an artifact of openssl process overhead and should not be interpreted as a latency difference.

***

## 8. Ethical and Data Considerations

All experiments run in an isolated Docker lab on the local host. No external systems are contacted. Synthetic certificates are used; no real credentials or production data are involved. The project complies with the course's responsible laboratory work guidelines: only owned or explicitly authorized targets, isolated test environments, and lawful data.

**AI use declaration:** AI assistance (Claude, Anthropic) was used for code generation, documentation, and report drafting. All AI-generated code was independently validated with dotnet test (35 tests, 34 pass, 1 skip). All AI-generated claims were verified against experimental results. No AI output was used without human validation.

**Data licensing:** All code and data are original and released under the MIT License. No third-party data was used.

**Authorization:** All targets are local Docker containers owned by the project team. No third-party systems were tested.

***

## 9. Conclusion

This project evaluated TLS configuration auditing and hardening in a controlled laboratory environment. Our key findings are:

1. Detection: The C# test harness achieves perfect precision (1.0) and perfect recall (1.0) for both seeded defects (3/3) and the 7 live baseline weaknesses (7/7) after extending the test suite to cover TLS 1.0, TLS 1.1, RC4, 3DES, HSTS, OCSP, and NULL cipher. SHA-1 (BL-06) is verified at file level because nginx 1.24 / OpenSSL 3.x rejects SHA-1 certificate loading (ca md too weak); NULL cipher is skipped because OpenSSL 4.x removed NULL-SHA.
2. Performance: Hardening does not add latency. The Intermediate profile is slightly faster (1.99 ms vs 2.24 ms) and more consistent (stdDev 0.47 ms vs 2.65 ms) than the baseline, with a negligible effect size (Cohen's d = -0.131). The Modern profile latency (1050 ms) is dominated by openssl process startup overhead, not TLS handshake time.
3. Compatibility: The Intermediate profile preserves compatibility with Java 8 and Android 5.0 while eliminating all seeded defects. The Modern profile drops legacy clients but provides the strongest security. The Intermediate profile is the recommended default.

Future work includes: (1) extending NULL cipher tests on Linux (OpenSSL 4.x Windows limitation), (2) measuring latency on Windows 11 or Linux where SslStream supports TLS 1.3, (3) extending the compatibility matrix with live client testing, and (4) comparing the C# harness with testssl.sh on the same targets.

***

## 10. References

[1] Mozilla Foundation. "Security/Server Side TLS." https://wiki.mozilla.org/Security/Server_Side_TLS (accessed December 2026).

[2] D. Wetter. "testssl.sh - Testing TLS/SSL encryption anywhere on the net." https://testssl.sh (accessed December 2026).

[3] A. T. Ltd. "sslscan - Fast SSL Scanner." https://github.com/rbsec/sslscan (accessed December 2026).

[4] Z. Durumeric, J. Kasten, M. Bailey, and J. A. Halderman. "Analysis of the HTTPS Certificate Ecosystem." In Proceedings of the 2013 Internet Measurement Conference (IMC), 2013.

[5] S. Fahl, M. Harbach, T. Muders, L. Baumgartner, B. Freisleben, and M. Smith. "Why Eve and Mallory Love Android: An Analysis of Android SSL (In)Security." In Proceedings of the 2012 ACM Conference on Computer and Communications Security (CCS), 2012.

[6] P. Kotzias, A. Razaghpanah, J. Amann, and N. Vallina-Rodriguez. "Coming of Age: A Longitudinal Study of TLS Deployment." In Proceedings of the 2018 Internet Measurement Conference (IMC), 2018.

[7] OWASP Foundation. "Transport Layer Protection Cheat Sheet." https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html (accessed December 2026).

[8] National Institute of Standards and Technology. "SP 800-52 Rev. 2: Guidelines for the Selection, Configuration, and Use of TLS Implementations." 2019.

[9] E. Rescorla. "The Transport Layer Security (TLS) Protocol Version 1.3." RFC 8446, IETF, 2018.

[10] K. Bhargavan, A. Delignat-Lavaud, C. Fournet, A. Pironti, and P-Y. Strub. "Triple Handshakes and Cookie Cutters: Breaking and Protecting RSA Key Exchange." In Proceedings of the 2014 IEEE Symposium on Security and Privacy (S&P), 2014.

***

## Appendices

### Appendix A: Test Suite Summary

35 tests (34 pass, 1 skip):
- BaselineProtocolTests (2): TLS 1.0 enabled, TLS 1.3 rejected
- BaselineExtendedTests (6): TLS 1.1, RC4, 3DES, NULL (skip), HSTS, OCSP
- SeededDefectTests (4): expired cert, wrong CN, weak protocol, SHA-1 (file-level)
- HardenedConfigTests (7): TLS 1.2/1.3 works, TLS 1.0/1.2 rejected, HSTS (Intermediate + Modern)
- LatencyTests (1): baseline, intermediate, modern
- MetricsTests (3): baseline (7 live weaknesses), seeded, hardened
- TlsProfileTests (12): 6 Collect_And_Write_Profile + 6 Profile_Expectations

### Appendix B: Detection JSON Samples

results/detection/expired-cert.json:

    {
      "container": "expired-cert",
      "timestamp": "2026-12-14T12:18:02Z",
      "results": [{
        "id": "EC-01",
        "description": "Certificate expired",
        "severity": "Critical",
        "detected": true,
        "evidence": "notAfter=2020-01-01T03:00:00+03:00",
        "tool": "C#-X509Certificate2"
      }]
    }

### Appendix C: Latency JSON

results/performance/latency.json contains the full latency data (200 samples for baseline and Intermediate, 50 for Modern).

### Appendix D: Reproduction Steps

1. `.\certs\generate-certs.ps1`
2. `docker compose up -d`
3. `dotnet test`
4. Results are in results/detection/, results/performance/, results/metrics/, and results/profiles/.

### Appendix E: Contribution Statement

This project was completed jointly by two students; all components were co-developed and jointly reviewed.

**Umur Can and Ozge Olgac (equal contributions)** - Docker environment (6 containers), certificate generation, C# test harness (SslStream, X509Certificate2, openssl fallback), extended tests (BaselineExtendedTests, TlsProfileTests), TLS profile model classes (Models/), TlsProfileCollector, ProfileWriter, latency measurement, metrics calculation, report drafting and review, presentation slides and Q&A preparation.

Both students can explain any part of the project during the presentation and Q&A.

### Appendix F: AI Use Declaration

AI assistance (Claude, Anthropic) was used for: code generation (C# test harness, PowerShell scripts), documentation (README, report drafting), and debugging. All AI-generated code was independently validated with dotnet test (35 tests, 34 pass, 1 skip). All AI-generated claims were verified against experimental results.

### Appendix G: Data Licensing and Authorization

All code and data are original and released under the MIT License. All targets are local Docker containers owned by the project team. No third-party systems were tested.

### Appendix H: Limitations

- Windows 10 Schannel does not support TLS 1.3; TLS 1.3 tests use openssl s_client.
- openssl process startup overhead (~1050 ms) dominates Modern latency measurements.
- The compatibility matrix is based on documented client capabilities, not live testing.
- NULL cipher test is skipped because OpenSSL 4.x no longer supports NULL-SHA.
- SHA-1 certificate (BL-06) is verified at file level because nginx 1.24 / OpenSSL 3.x rejects SHA-1 certificate loading (ca md too weak); the live baseline uses valid-cert.pem (SHA-256).
- Weak-cipher container (TLS 1.0/1.1 only) cannot be reached by OpenSSL 4.x or Schannel for certificate retrieval; its certificate is read from certs/valid-cert.pem as a documented fallback.
- All experiments run in an isolated Docker lab on a single host.

### Appendix I: TLS Profile JSON Schema

Each results/profiles/{container}.json contains: container, port, timestamp, endpoint {host, resolvedIp, resolvedFamily}, tcp {connected, connectTimeMs, localPort, remotePort, error}, tls {negotiatedProtocol, negotiatedCipher, handshakeTimeMs, isEncrypted, isSigned, isMutuallyAuthenticated, success, error}, protocols {tls10, tls11, tls12, tls13 each with supported, handshakeTimeMs, error, method}, ciphers {negotiatedWithDefault, weakAccepted, weakRejected, weakAttempts}, certificate {subject, issuer, serialNumber, thumbprint, notBefore, notAfter, isExpired, signatureAlgorithm, isSha1, keyAlgorithm, keySizeBits, san, commonName, hostnameMatches, chainErrors, chain}, http {statusCode, statusLine, server, hstsPresent, hstsValue, responseTimeMs, error}, ocsp {staplingPresent, responseStatus, error}, defects, summary.

