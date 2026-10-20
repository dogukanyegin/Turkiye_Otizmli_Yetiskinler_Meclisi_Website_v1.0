# Türkiye Otizmli Yetişkinler Meclisi — İşlevsellik ve Güvenlik Test Özeti

**Sürüm:** 1.0.0 — 18 Ekim 2026

## Tamamlanan testler

1. 13 halka açık sayfanın yüklenmesi, CSP ve X-Frame-Options başlıkları.
2. Yeni üyelik başvurusunun inceleme durumuna alınması.
3. CSRF geçersizliği ve farklı Origin denemesinin reddi.
4. Yöneticide zorunlu TOTP, tek kullanım kodunun tekrar kullanımının engellenmesi.
5. Tek oy, ayrı oy sandığı, anonim oy makbuzu doğrulaması ve oy tekrarı engeli.
6. Açık oylamada ara sonuçların saklanması; kapanışta sonuç görüntülenmesi.
7. Seçmen listesinin yayımlamada dondurulması ve sonradan onaylananların reddi.
8. Yetkisiz üyenin yönetim işlevlerine erişememesi.
9. Mesajlarda ve blog içeriğinde HTML/JavaScript enjeksiyonunun escape edilmesi.
10. Üye önerisinin yetkili tarafından karar taslağına dönüştürülmesi.
11. Yayımlanmış seçimde aday ve pusula değiştirme girişiminin reddi.
12. Parola değişikliği ve tüm oturumların geçersizleştirilmesi.
13. CSV oy sonuç raporuna yalnızca oylama kapandıktan sonra erişim.

**Son otomatik çalışma:** `12 passed` (pytest test fonksiyonu sayısı; bazıları birden fazla davranışı doğrular).

## Tasarım doğrulaması

- Masaüstü (1440px) ve mobil (390px) tasarım render edildi.
- Her iki görünümde de yatay taşma bulunmadı.
- Dijital karar pusulası demo hesapla render edildi; demo verisi kurulum paketine alınmadı.

## Canlı kullanımdan önce tamamlanması gereken işler

- Bağımsız uygulama ve seçim güvenliği testi (penetrasyon testi dahil).
- E-posta adresi doğrulaması ve güvenli hesap kurtarma sistemi.
- Gerçek seçmen uygunluğunu ve çoklu hesap girişimlerini ele alan üyelik yönergesi.
- Şifreli yedekleme, saklama/silme politikası ve olay müdahalesi.
- Seçim yüksek önem arz ediyorsa bağımsız kriptografik denetim veya uzman sistemi.
- Gerçek DNS, HTTPS, sunucu güvenlik ayarları ve üretimdeki testler.

**Bu paket güvenlik önlemleri içerir, ancak bağımsız güvenlik sertifikası değildir.**
