# NemesIIS kontrol betiği

NemesIIS (CVE-2026-142748), klasik ASP.NET (.NET Framework 3.5–4.8.1) çalıştıran IIS sunucularında kimlik doğrulaması olmadan uzaktan kod çalıştırmaya izin veren bir açık. Yaması 8 Aralık 2026'da çıktı ve 9 Aralık'tan beri aktif olarak sömürülüyor. ASP.NET Core etkilenmiyor.

Yamayı kurmak tek başına yetmiyor. Saldırganlar sunucunun ASP.NET machineKey değerini bellekten alıyor ve Aralık güncellemesi bu anahtarı geçersiz kılmıyor. Bu betik, sunucunuzun yamalı olup olmadığını ve yamadan önce içeri girilmiş olabileceğine dair bilinen izleri kontrol eder.

## Neye bakar

1. IIS (W3SVC) kurulu mu
2. .NET Framework sürümü Aralık 2026 düzeltmesini içeriyor mu
3. IIS loglarında yayımlanmış saldırı desenleri
4. Windows\Temp ve ProgramData altında bilinen dosya izleri
5. Site klasörlerinde belirtilen tarihten sonra değişmiş .aspx, .ashx, .asmx, .config ve .dll dosyaları
6. Olay günlükleri: 4663, 4688 / Sysmon 1 (w3wp alt süreçleri), 7045 (yeni servis), 4720 (yeni hesap)
7. Bilinen saldırgan alan adları ve IP adresleri (DNS önbelleği, açık bağlantılar)
8. web.config ve machine.config içinde sabit yazılmış machineKey var mı

Betik machineKey değerlerini ekrana yazmaz, yalnızca sabit tanımlı olup olmadığını söyler.

## Nasıl çalıştırılır

Sunucuda yönetici olarak açılmış bir PowerShell penceresinde:

```powershell
powershell -ExecutionPolicy Bypass -File .\NemesIIS-Kontrol.ps1
```

Daha eski bir tarihten itibaren bakmak ve sonucu JSON olarak kaydetmek için:

```powershell
powershell -ExecutionPolicy Bypass -File .\NemesIIS-Kontrol.ps1 -Since 2026-11-25 -OutFile C:\temp\nemesiis.json
```

`-Since` verilmezse 1 Aralık 2026'dan sonrasına bakılır. Windows PowerShell 5.1 ile çalışır.

## Sonucu okuma

Her satır bir seviyeyle başlar:

- **KRITIK**: saldırı izi bulundu ya da .NET yaması eksik.
- **UYARI**: bakılması gereken bir durum var (ör. sabit machineKey, okunamayan log).
- **BILGI**: bilgilendirme.
- **TAMAM**: kontrol geçti.

En alttaki **SONUC** satırı ne yapmanız gerektiğini özetler. Saldırı izi çıkarsa sunucuyu ağdan ayırmayı, logları saklamayı ve machineKey'i yenilemeyi değerlendirin.

## Bilmeniz gerekenler

- Temiz sonuç garanti değildir. Bellekte çalışan bir implant diske iz bırakmaz ve sunucu yeniden başlatıldığında kaybolur; çalınan anahtar ise geçerli kalır. Yaması geciken ve internete açık sunucularda machineKey'i iz bulunmasa da yenilemenizi öneririz.
- 4663 ve 4688 olay denetimi Windows'ta varsayılan olarak kapalıdır. Bu olaylarda iz çıkmaması tek başına temiz anlamına gelmez.
- Saldırı desenleri ve izler 8–10 Aralık 2026 tarihli güvenlik araştırması yayınlarından alınmıştır. Yeni izler yayımlandıkça betik güncellenecektir.

## Dosya doğrulama

SHA-256: `cfa82462a6de3af30cb16d804d25f85b614b33e2d7819c519d8479138a2f066d`

```powershell
Get-FileHash .\NemesIIS-Kontrol.ps1 -Algorithm SHA256
```
