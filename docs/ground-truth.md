# Baseline Ground Truth (configs/baseline/nginx.conf)

| ID    | Zayiflik                | Severity |
|-------|-------------------------|----------|
| BL-01 | TLS 1.0 etkin           | High     |
| BL-02 | TLS 1.1 etkin           | Medium   |
| BL-03 | RC4 cipher etkin        | High     |
| BL-04 | 3DES cipher etkin       | Medium   |
| BL-05 | NULL cipher etkin       | Critical |
| BL-06 | SHA-1 sertifika (file-level test only) | High     |
| BL-07 | HSTS basligi yok        | Medium   |
| BL-08 | OCSP stapling yok       | Low      |


Note: SHA-1 certificate detection is verified at file level (Sha1Certificate_IsDetected reads certs/sha1-cert.pem). The live baseline uses valid-cert.pem (SHA-256) because nginx 1.24/OpenSSL 3.x rejects SHA-1 at load time (ca md too weak) even with ssl_conf_command.

