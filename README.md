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
