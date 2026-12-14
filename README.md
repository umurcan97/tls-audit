# TLS Audit & Hardening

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
- OpenSSL 4.x TLS 1.0 istemci desteğini kaldırdı; TLS 1.0 doğrulaması .NET SslStream ile yapılır.

## Proje Yapisi

    tls-audit/
      configs/baseline/nginx.conf
      certs/generate-certs.ps1
      src/TlsAudit.Core/
      src/TlsAudit.Tests/
      docs/ground-truth.md
      results/
      docker-compose.yml
      README.md

## Faz 3 - Seeded Defect Containers

| Container | Port | Seeded Defect | Defect ID | Test |
|-----------|------|---------------|-----------|------|
| baseline | 8443 | TLS 1.0/1.1, SHA-1 cert, weak ciphers | BL-01..BL-08 | 2 tests |
| expired-cert | 8446 | Expired certificate | EC-01 | ExpiredCert_IsDetected |
| wrong-cn | 8447 | CN/SAN mismatch | WH-01 | WrongCN_IsDetected |
| weak-cipher | 8448 | TLS 1.0/1.1 only (TLS 1.2 rejected) | WP-01 | WeakProtocol_IsDetected |

## Test Suite

- BaselineProtocolTests: 2 tests (TLS 1.0 enabled, TLS 1.3 rejected)
- SeededDefectTests: 4 tests (expired cert, wrong CN, weak protocol, SHA-1)
- Total: 6 tests, all passing

## Detection Results

JSON reports are written to results/detection/ after each test run:
- expired-cert.json
- wrong-cn.json
- weak-protocol.json
- sha1-defect.json

## Faz 4 - Hardened Configurations

| Container | Port | Profile | Features |
|-----------|------|---------|----------|
| hardened-intermediate | 8444 | Mozilla Intermediate | TLS 1.2+1.3, strong ciphers, HSTS, OCSP |
| hardened-modern | 8445 | Mozilla Modern | TLS 1.3 only, HSTS, OCSP |

## Hardened Test Suite (7 tests)

- Intermediate_TLS12_Works
- Intermediate_TLS13_Works (openssl, Windows 10 Schannel sinirlamasi)
- Intermediate_TLS10_Rejected
- Intermediate_HasHSTS
- Modern_TLS13_Works (openssl)
- Modern_TLS12_Rejected
- Modern_HasHSTS (openssl)

## Windows 10 TLS 1.3 Sinirlamasi

Windows 10 Schannel TLS 1.3'u desteklemez. Bu nedenle TLS 1.3 testleri
SslStream yerine openssl s_client cagrisi ile yapilir.
Sunucu tarafinda TLS 1.3 calistigi openssl ile dogrulanmistir.
