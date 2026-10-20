# TOYM kurulumu — kısa yol

**Windows:** `start_windows.bat` çalıştırın. İlk kurulum tamamlandıktan sonra terminali açık tutun. Site: `http://127.0.0.1:8080`. İlk yönetici hesabını açmak için ayrıca komut satırında `python -m assembly.cli create-admin --name "Yonetici" --email "e-posta@alanadi.org"` çalıştırın. Parola (12+ karakter) ve doğrulayıcı uygulama (TOTP) gerekir.

**VPS:** `.env.example` içinden gerçek `.env` üretin. Gizli anahtarı ve alan adını değiştirin, Docker Compose kurun; `README.md` içindeki 7 adımı takip edin. HTTP ile internete yayımlamayın. Site DNS ve barındırma altyapısı satın alınmadıkça internette aktif olmaz.

**Meclis:** bağımsız gönüllü girişim; Türkiye'de resmî dernek olarak tescil edilmiş sayılmaz. Bu sitenin iç seçimleri devlet seçimi değildir.

**Güvenlik:** kurulumdan sonra kendi sahte üyelerinizle test yapın, internete açılmadan önce bağımsız güvenlik incelemesi ve seçmen doğrulama prosedürü hazırlayın. Kaynak kod, veri tabanı ve şifreler herkese açık Git deposuna birlikte yüklenmemelidir.
