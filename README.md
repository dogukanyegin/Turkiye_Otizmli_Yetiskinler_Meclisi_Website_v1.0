# Türkiye Otizmli Yetişkinler Meclisi — TOYM

**Assembly of Autistic Adults of Türkiye** — bağımsız, gönüllü ve henüz tescil edilmemiş bir sivil girişim için **çalıştırılabilir web uygulaması**.

## Modüller

- Özgün kurumsal ana sayfa, hakkımızda, ilkeler, gizlilik, güvenlik
- Üyelik başvuruları ve yönetici onaylı seçmen havuzu
- Üye paneli, parola değiştirme ve tüm oturumları kapatma, seçimler, kararlar, katılım kayıtları
- Seçim hazırlığı, aday listesi, takvim, seçmen listesi dondurma
- Ayrı seçim sandığı, tek oy kontrolü, oy makbuzu ve kontrol formu
- Üye önerisi, moderasyon, karar taslağı ve kabul/ret/çekimser oyu
- Kararlarda asgari katılım, basit kabul çoğunluğu; sonuçlar yalnızca kapanışta
- Kapanan oylamalar için kişisel veri içermeyen CSV sonuç raporu
- Üye müzakeresi, yorum moderasyonu
- Blog / haber editörü, iletişim gelen kutusu, yönetim işlem kayıtları
- Rol tabanlı erişim, Argon2id, admin/moderatör/seçim komiseri için TOTP 2FA
- CSRF ve Origin denetimi, sunucuda oturum, hız sınırları, içerik güvenliği politikası
- Mobil uyum, klavye erişimi, Türkçe arayüz, üçüncü taraf izleme betiği yok

## Hızlı başlangıç — Windows

1. ZIP'i çıkarın, terminali bu klasörde açın. **Python 3.11+** kurulu olmalı.
2. `python -m pip install -r requirements.txt`
3. `python setup_local.py` — rastgele gizli anahtarlı yerel `.env` oluşturur.
4. `python -m assembly.cli create-admin --name "Yönetici" --email "siz@ornek.com"` — parolayı güvenli biçimde sorar. **Gösterilen TOTP anahtarını** Authenticator uygulamasına kaydedin.
5. `python run_local.py`
6. `http://127.0.0.1:8080` sitesini, `/login` üye girişini, `/admin` yönetim panelini açın.

Veya `start_windows.bat` ile bağımlılık yükleme ve yerel siteyi başlatma adımlarını gerçekleştirebilirsiniz. Yönetici hesabının bir kere manuel oluşturulması gerekir.

## Linux / VPS — Docker + HTTPS

1. Önce `.env.example` dosyasını `.env` olarak kopyalayın.
2. `ASSEMBLY_SECRET` için `python -c "import secrets;print(secrets.token_urlsafe(48))"` ile üretilmiş **yeni** gizli anahtar kullanın.
3. `ASSEMBLY_SITE_URL=https://sizin-alan-adiniz.org`, `ASSEMBLY_ALLOWED_HOSTS=sizin-alan-adiniz.org`, `ASSEMBLY_COOKIE_SECURE=1` ayarlayın.
4. `.env` dosyasına `SITE_DOMAIN=sizin-alan-adiniz.org` ekleyin. Alan adının A/AAAA kaydı VPS'e yönlenmiş olsun, 80/443 bağlantı noktaları açık olsun.
5. `mkdir -p data && chmod 700 data` (konteyner kullanıcısının dosya yazmasına uygun UID 10001 izinleri ayrıca ayarlanmalıdır, ör. `sudo chown 10001:10001 data`).
6. `docker compose build` ve `docker compose run --rm web python -m assembly.cli create-admin --name "Yönetici" --email "siz@ornek.com"`.
7. `docker compose up -d`.
8. Caddy, geçerli DNS ve erişilebilir 80/443 bağlantı noktalarıyla HTTPS sertifikası almaya çalışır.

**Uyarı:** `--forwarded-allow-ips "*"` bu Compose ağında yalnızca Caddy'nin uygulamaya erişmesine güvenerek kullanılıyor; `web` servisinin portunu doğrudan internete açmayın.

### Rol ve 2FA

Aktif bir üyeyi moderatör veya seçim görevlisine dönüştürmeden önce yetkilinin sunucuda çalıştırması gerekir:

`docker compose exec web python -m assembly.cli enroll-totp --email "uye@ornek.org"`

Komuttan çıkan TOTP anahtarı özel olarak üyeye aktarılır; yönetim panelinde yetki verildikten sonra tekrar giriş için TOTP zorunludur. Yönetici hesaplarının 2FA sıfırlaması sunucu erişimi olan operatörce yapılır.

## Oylama modeli

1. Yönetici/komiser bir **taslak** seçim ya da karar oylaması oluşturur.
2. Seçim taslağına en az 2 farklı **onaylı aktif üye aday** ekler. Kararda `Kabul`, `Ret`, `Çekimser` otomatik tanımlıdır.
3. **Yayımla** düğmesine basıldığında mevcut aktif üyelerin seçmen listesi dondurulur.
4. Belirtilen UTC zaman aralığında her uygun üye bir kez oy kullanır.
5. Tek SQLite transaction'ında `participation(poll_id, member_id)` ve `ballot_box(poll_id, option_id, receipt_hash)` kayıtları üretilir. Oy tercihinin bağlı olduğu üye ID'si aynı sandık tablosunda bulunmaz. Sandık kaydına zaman damgası eklenmez.
6. Kullanıcı benzersiz rastgele makbuz alır; `/verify-vote` üzerinden kaydın varlığını, seçimi ifşa etmeksizin doğrular.
7. Yalnızca kapanışta toplu oy sayıları gösterilir. Seçimde katılım eşiği sağlanmazsa sonuç geçerli sayılmaz; en yüksek oyda eşitlik varsa yeni oylama gerekeceği bildirilir. Karar `katılım >= quorum` ve `Kabul > Ret` olduğunda kabul edilir. `Çekimser` katılıma dâhildir, çoğunluk hesabına dahil değildir.

**Sınır:** Bu yöntem bireysel tercihlerle üyeleri doğrudan bağlamasa da tam kriptografik gizlilik, oy bağımsızlığı, anonimleştirilmiş ağ erişimi ve uçtan uca doğrulanabilir oy güvenliği sağlamaz. Veritabanı yöneticisinin erişimine, istemci ve sunucu kayıtlarına, eşzamanlı az sayıdaki kullanıcının örüntülerine bağlı dolaylı yeniden ilişkilendirme riskleri vardır. Bu, resmî veya hukuken bağlayıcı seçim sistemi olarak değerlendirilmemelidir.

## Önemli üretim eksikleri / dağıtım kontrol listesi

- [ ] Doğrulanmış üyelik ve seçmen uygunluğu politikası (yetişkinlik/üyelik bağımsız biçimde doğrulanmalı; sağlık raporu istemeyin)
- [ ] E-posta doğrulama, hesap kurtarma ve üye hesapları için 2FA
- [ ] Yetkili hesaplar için cihaz bazlı güvenlik anahtarı / WebAuthn değerlendirmesi
- [ ] Bağımsız penetrasyon testi, kod denetimi ve seçim güvenliği değerlendirmesi
- [ ] GDPR/KVKK uyumlu saklama süreleri, bilgilendirme ve veri silme/erişim süreçleri
- [ ] Otomatik, şifreli, test edilmiş **yedekleme ve geri yükleme**
- [ ] Trafik koruması / DDoS, gerçek IP işleme, izleme ve olay müdahale planı
- [ ] Zaman eşitleme (NTP), sunucu ve bağımlılık güvenlik güncellemeleri
- [ ] Oylama politikası: adaylık, itiraz, seçim komisyonu bağımsızlığı ve denetim
- [ ] Üretimde daha fazla üye ve yüksek yazma trafiğinde PostgreSQL'e geçiş

**Özellikle:** mevcut kod kapsamlı başlangıç uygulamasıdır, mutlak güvenlik garantisi veya dış güvenlik denetimi değildir. Henüz internete açılmadı ve gerçek üyelik verisi barındırmıyor.

## Birim testleri

Önce `python -m pip install -r requirements-dev.txt`, ardından `python -m pytest -q`.

Proje dosyaları: `assembly/app.py` (sunucu), `assembly/db.py` (veritabanı), `assembly/security.py` (güvenlik), `assembly/cli.py` (yönetici kurulum), `assembly/templates`, `assembly/static`, `tests`.

## Offline application-secret rotation

Stop all application workers and prevent concurrent database writes. Take a consistent, access-controlled database backup and retain the old secret separately until verification succeeds. Configure the current `ASSEMBLY_SECRET` and a fresh cryptographically random `ASSEMBLY_SECRET_NEXT` via the deployment secret manager (do not put values into command arguments or Git). Run `python -m assembly.cli rotate-totp-key` in the same environment against the production database. All TOTP records are decrypted first and re-encrypted with AES-256-GCM under the new derived key; existing sessions are revoked. Any undecipherable record aborts the database transaction. After successful commit, change `ASSEMBLY_SECRET` to the next value, remove `ASSEMBLY_SECRET_NEXT`, restart workers and test staff login before reopening traffic. If deployment fails, restore the consistent backup and previous secret together. This is a coordinated offline operation, not an online/atomic secret-manager update. To migrate legacy records without key rotation, run `python -m assembly.cli migrate-totp` with the current secret.
