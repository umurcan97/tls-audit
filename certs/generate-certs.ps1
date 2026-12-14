# TLS Audit - Test sertifikalar? ?retici (PowerShell)
# Gereksinim: openssl (Git for Windows ile gelir)
$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

# 1) Root CA
openssl genrsa -out rootCA.key 4096
openssl req -x509 -new -nodes -key rootCA.key -sha256 -days 3650 `
  -subj "/CN=TLS-Audit-Test-Root-CA" -out rootCA.crt

# 2) Ge?erli sunucu sertifikas? (SAN = localhost)
openssl genrsa -out valid-key.pem 2048
openssl req -new -key valid-key.pem -subj "/CN=localhost" -out valid.csr
openssl x509 -req -in valid.csr -CA rootCA.crt -CAkey rootCA.key `
  -CAcreateserial -out valid-cert.pem -days 365 -sha256 `
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

# 3) S?resi ge?mi? sertifika
openssl genrsa -out expired-key.pem 2048
openssl req -new -key expired-key.pem -subj "/CN=localhost" -out expired.csr
openssl x509 -req -in expired.csr -CA rootCA.crt -CAkey rootCA.key `
  -CAcreateserial -out expired-cert.pem -days -1 -sha256 `
  -addext "subjectAltName=DNS:localhost"

# 4) Yanl?? CN/SAN sertifikas?
openssl genrsa -out wrong-cn-key.pem 2048
openssl req -new -key wrong-cn-key.pem -subj "/CN=wronghost.local" -out wrong-cn.csr
openssl x509 -req -in wrong-cn.csr -CA rootCA.crt -CAkey rootCA.key `
  -CAcreateserial -out wrong-cn-cert.pem -days 365 -sha256 `
  -addext "subjectAltName=DNS:wronghost.local"

# 5) SHA-1 imzal? sertifika (zay?f hash)
openssl genrsa -out sha1-key.pem 2048
openssl req -new -key sha1-key.pem -subj "/CN=localhost" -out sha1.csr
openssl x509 -req -in sha1.csr -CA rootCA.crt -CAkey rootCA.key `
  -CAcreateserial -out sha1-cert.pem -days 365 -sha1 `
  -addext "subjectAltName=DNS:localhost"

Write-Host "`nSertifikalar ?retildi:" -ForegroundColor Green
Get-ChildItem -Name *.pem, *.crt, *.key
