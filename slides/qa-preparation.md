# Q&A Preparation - CYS5021 TLS Audit Project

## Muhtemel Sorular ve Cevaplar (20 saniyelik)

### S1: Neden testssl.sh degil de C# kullandiniz?

**Cevap:** C# SslStream ve X509Certificate2 siniflari TLS el sikismasini programatik olarak kontrol etmemizi sagliyor. testssl.sh shell tabanli bir arac; C# ile ayni testleri otomatiklestirip JSON raporu uretebiliyoruz. Ayrica C# kodu, CI/CD pipeline ina entegre edilebilir. testssl.sh i karsilastirma baseline i olarak kullandik.

### S2: Cohens d nedir, neden kullandiniz?

**Cevap:** Cohens d, iki grup arasindaki farkin buyuklugunu olcen bir istatistiksel metrik. d = (mean2 - mean1) / pooledStd. |d| < 0.2 ihmal edilebilir, 0.2-0.5 kucuk, 0.5-0.8 orta, >= 0.8 buyuk. Baseline vs Intermediate icin d = -0.131 (ihmal edilebilir) - yani hardening latency eklemiyor. Sadece ortalama degil, efekt buyuklugunu de raporladik.

### S3: Windows 10 Schannel TLS 1.3 desteklemiyor - bu sonuclari nasil etkiledi?

**Cevap:** Windows 10 Schannel TLS 1.3 u desteklemedigi icin SslStream ile TLS 1.3 baglantisi kuramadik. Cozum olarak openssl s_client cagrisini Process.Start ile yapip ciktisini parse ettik. Bu, Modern profil icin latency olcumunde openssl process baslatma overhead i (~1050 ms) ekledi. Bu bir olcum artefakti, sunucunun gercek latency si degil. Raporda Threats to Validity bolumunde belgeledik.

### S4: Baseline da neden 8 zayiflik var?

**Cevap:** Baseline i kasten zayif yapilandirdik: TLS 1.0/1.1 acik, RC4/3DES/NULL cipher lar, SHA-1 sertifika, HSTS yok, OCSP stapling yok. Bu 8 zayiflik, gercek dunyada sik gorulen TLS yapilandirma hatalarini temsil ediyor. Ground truth olarak docs/ground-truth.md de etiketledik (BL-01..BL-08).

### S5: OpenSSL 4.x NULL cipher desteklemiyor - bu bir sorun mu?

**Cevap:** OpenSSL 4.x, NULL-SHA cipher ini kaldirmis. Bu nedenle WeakCipher_NULL_IsEnabled_Baseline testini Skip ile isaretledik. Sunucu tarafinda NULL-SHA hala acik olabilir, ancak OpenSSL istemcisi bu cipher i teklif edemedigi icin baglanti kurulamiyor. Bu bir platform sinirlamasi; raporda Limitations bolumunde belgeledik. Diger 7 zayiflik icin testler calisiyor ve recall = 1.0.

### S6: Hardening neden latency eklemiyor?

**Cevap:** Intermediate profil TLS 1.3 u de aciyor. TLS 1.3, TLS 1.2 ye kiyasla daha verimli bir el sikisma sunar (1-RTT vs 2-RTT). Baseline da TLS 1.0/1.1 de acik oldugu icin bazi baglantilar eski protokollerle kuruluyor ve daha yavas. Sonuc: Intermediate ortalamada 1.99 ms, baseline 2.24 ms - Intermediate daha hizli. Ayrica Intermediate in standart sapmasi daha dusuk (0.47 ms vs 2.65 ms) - daha tutarli.

### S7: Intermediate ve Modern arasindaki fark ne?

**Cevap:** Intermediate: TLS 1.2 + TLS 1.3, guclu cipher lar, HSTS, OCSP stapling. Modern: sadece TLS 1.3, en guclu cipher lar, HSTS, OCSP. Modern daha guvenli ama eski istemcileri (Java 8, Android 5, IE 11, Windows 10 Schannel) desteklemez. Intermediate, guvenlik ve uyumluluk arasinda denge saglar - onerilen varsayilan.

### S8: Gelecekte ne yapardiniz?

**Cevap:** (1) NULL cipher testini Linux ta calistirmak (OpenSSL 4.x Windows ta desteklemiyor), (2) latency yi Windows 11 de olcmek (Schannel TLS 1.3 destekliyor), (3) canli istemci uyumluluk testi yapmak (gercek tarayici/istemci populasyonu ile), (4) C# harness i testssl.sh ile ayni hedeflerde karsilastirmak.

### S9: Neden 200 ornek baseline/Intermediate, 50 ornek Modern?

**Cevap:** Baseline ve Intermediate icin SslStream kullandik - her baglanti ~2 ms, 200 ornek 0.5 saniye suruyor. Modern icin openssl process i her olcumde yeni process baslatiyor (~1050 ms), 200 ornek 3.5 dakika surerdi. Bu nedenle 50 ornek yeterli (istatistiksel olarak anlamli). Bu farki Method ve Threats to Validity bolumlerinde belgeledik.

### S10: Test harness inizi nasil dogruladiniz?

**Cevap:** Iki yolla: (1) dotnet test ile 23 test calistirdik (22 pass, 1 skip), (2) sonuclari ground truth ile karsilastirdik - precision/recall/F1 hesapladik. Baseline icin 8/8 zayiflik tespit edildi (F1 = 1.0). Seeded defect ler icin 3/3 tespit edildi (F1 = 1.0). Hardened icin 0 zayiflik (dogru).

## Backup Slaytlari (Sadece Soru Gelirse)

1. **Full testssl.sh JSON output** - Ham cikti ornegi
2. **Statistical details** - Confidence intervals, tum Cohens d degerleri
3. **Complete compatibility matrix** - 12 istemci
4. **Ground truth labels** - 13 seeded defect + severity
5. **Docker Compose file** - 6 servis tanimi
6. **Manual checklist** - 15 madde
7. **Repo structure** - Tum dosyalar
8. **Related work table** - 8 kaynak + gap analizi

## Sunum Zamanlamasi (10 dakika)

| Slayt | Sure | Kumulatif |
|-------|------|-----------|
| 1 Title | 0:30 | 0:30 |
| 2 RQs + Threat Model | 1:15 | 1:45 |
| 3 Test Environment | 1:00 | 2:45 |
| 4 Methodology | 1:15 | 4:00 |
| 5 Detection Results | 1:30 | 5:30 |
| 6 Latency Results | 1:30 | 7:00 |
| 7 Compatibility | 0:45 | 7:45 |
| 8 Limitations | 0:45 | 8:30 |
| 9 Conclusion | 0:45 | 9:15 |
| 10 Contributions + AI | 0:30 | 9:45 |
| 11 Questions | 0:15 | 10:00 |

**Buffer:** 15 saniye (9:30 da bitirmeyi hedefle)

## Sunum Sirasinda Dikkat Edilecekler

- Slaytlari okuma, slaytlar gorsel capa
- Her slayt icin 1 cumlelik ezber mesaj
- Zamani takip et, 6. slaytta 7 dakikayi gectiysen 7. slayti kisalt
- Hardening does not add latency - ana mesaj, vurgula
- Soru gelirse: cevapla, sonra bu detay backup slaytta de

