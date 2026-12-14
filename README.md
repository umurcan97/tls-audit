# TLS Audit & Hardening

**Authors:** Umur Can, Ozge Olgac

Yerel Docker lab ortaminda TLS yapilandirmalarini denetleme ve sertlestirme projesi.

## On Kosullar
- Docker Desktop (WSL 2 backend)
- .NET SDK 8+
- OpenSSL 4.x (Git for Windows ile gelir)

## Kurulum

    .\certs\generate-certs.ps1
    docker compose up -d

## Test

    dotnet test

## Baseline Hedef
https://localhost:8443 - kasten zayif TLS yapilandirmasi
(TLS 1.0/1.1 acik, RC4/3DES/NULL cipher'lar, SHA-1 sertifika, HSTS yok).

## Onemli Notlar
- nginx:1.24-alpine kullaniliyor; 1.27-alpine SHA-1 sertifikasini reddediyor (OpenSSL 3.x ca md too weak).
- ssl_conf_command CipherString "DEFAULT:@SECLEVEL=0" satiri OpenSSL security level'i dusurur.
- OpenSSL 4.x TLS 1.0 istemci destegini kaldirdi; TLS 1.0 dogrulamasi .NET SslStream ile yapilir.
- Windows 10 Schannel TLS 1.3 desteklemez; TLS 1.3 testleri openssl ile yapilir.

## Faz 2 - Baseline

| Container | Port | Config |
|-----------|------|--------|
| baseline | 8443 | TLS 1.0/1.1/1.2, SHA-1 cert, weak ciphers |

## Faz 3 - Seeded Defect Containers

| Container | Port | Seeded Defect | Defect ID | Test |
|-----------|------|---------------|-----------|------|
| baseline | 8443 | TLS 1.0/1.1, SHA-1 cert, weak ciphers | BL-01..BL-08 | 2 tests |
| expired-cert | 8446 | Expired certificate | EC-01 | ExpiredCert_IsDetected |
| wrong-cn | 8447 | CN/SAN mismatch | WH-01 | WrongCN_IsDetected |
| weak-cipher | 8448 | TLS 1.0/1.1 only (TLS 1.2 rejected) | WP-01 | WeakProtocol_IsDetected |

## Faz 4 - Hardened Configurations

| Container | Port | Profile | Features |
|-----------|------|---------|----------|
| hardened-intermediate | 8444 | Mozilla Intermediate | TLS 1.2+1.3, strong ciphers, HSTS, OCSP |
| hardened-modern | 8445 | Mozilla Modern | TLS 1.3 only, HSTS, OCSP |

## Test Suite (17 tests)

- BaselineProtocolTests: 2 tests (TLS 1.0 enabled, TLS 1.3 rejected)
- SeededDefectTests: 4 tests (expired cert, wrong CN, weak protocol, SHA-1)
- HardenedConfigTests: 7 tests (TLS 1.2/1.3, HSTS, TLS 1.0/1.2 rejection)
- LatencyTests: 1 test (baseline, intermediate, modern)
- MetricsTests: 3 tests (baseline, seeded, hardened)

## Faz 5 - Latency Measurement

| Container | Samples | Mean (ms) | Median (ms) | P95 (ms) | P99 (ms) | StdDev (ms) |
|-----------|---------|-----------|-------------|----------|----------|-------------|
| baseline | 200 | 2.24 | 1.92 | 2.89 | 5.10 | 2.65 |
| hardened-intermediate | 200 | 1.99 | 1.94 | 2.55 | 4.28 | 0.47 |
| hardened-modern | 50 | 1050.11 | 1050.99 | 1067.61 | 1084.33 | 10.34 |

Cohen's d:
- Baseline vs Intermediate: -0.131 (negligible)
- Baseline vs Modern: 138.831 (large, but artifact of openssl process overhead)
- Intermediate vs Modern: 143.205 (large, but artifact of openssl process overhead)

Key finding: Hardening does NOT add latency. Intermediate is slightly faster
and more consistent than baseline. Modern measurements are dominated by
openssl process startup overhead (~1050 ms), not actual TLS handshake time.

## Faz 6 - Metrics (Precision/Recall/F1)

### Baseline
| Metric | Value |
|--------|-------|
| True Positives | 2 (BL-01 TLS 1.0, BL-06 SHA-1) |
| False Positives | 0 |
| False Negatives | 6 (BL-02, BL-03, BL-04, BL-05, BL-07, BL-08) |
| Precision | 1.0 |
| Recall | 0.25 |
| F1 | 0.4 |

### Seeded Defects
| Metric | Value |
|--------|-------|
| True Positives | 3 (EC-01, WH-01, WP-01) |
| False Positives | 0 |
| False Negatives | 0 |
| Precision | 1.0 |
| Recall | 1.0 |
| F1 | 1.0 |

### Hardened
- Zero defects expected, zero detected, zero false positives

## Detection Results

JSON reports are written to results/detection/:
- expired-cert.json
- wrong-cn.json
- weak-protocol.json
- sha1-defect.json

## Latency Results

Results are in results/performance/latency.json
Metrics: mean, median, stdDev, min, max, P95, P99

## Metrics Results

Results are in results/metrics/:
- baseline-metrics.json
- seeded-metrics.json

## Proje Yapisi

    tls-audit/
      configs/baseline/nginx.conf
      configs/hardened-intermediate/nginx.conf
      configs/hardened-modern/nginx.conf
      configs/expired-cert/nginx.conf
      configs/wrong-cn/nginx.conf
      configs/weak-cipher/nginx.conf
      certs/generate-certs.ps1
      src/TlsAudit.Core/
      src/TlsAudit.Tests/
      docs/ground-truth.md
      results/detection/
      results/performance/
      results/metrics/
      docker-compose.yml
      README.md

