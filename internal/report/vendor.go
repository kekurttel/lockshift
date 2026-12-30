package report

import (
	"fmt"
	"strings"

	"github.com/kekurttel/lockshift/internal/model"
)

// VendorQuestionnaireParams holds template inputs for the plain-text vendor
// readiness questionnaire (spec 11 §3.1, §3.2). All fallback placeholders use
// strictly ASCII uppercase names to avoid Turkish i/İ case-folding issues (NV-21).
type VendorQuestionnaireParams struct {
	VendorName    string
	ProductName   string
	VendorContact string
	SystemName    string
	Version       string
	DueDate       string
	SenderName    string
	CompanyName   string
	Lang          string // "en" (default) or "tr"
}

// VendorOverdue reports whether a vendor record is overdue as of YYYY-MM-DD
// (status == "contacted" and asOf > due, spec 11 §3), or was marked overdue by hand.
func VendorOverdue(v model.Vendor, asOf string) bool {
	if strings.EqualFold(strings.TrimSpace(v.Status), "overdue") {
		return true
	}
	if !strings.EqualFold(strings.TrimSpace(v.Status), "contacted") {
		return false
	}
	dueT, ok1 := parseISODate(v.Due)
	asOfT, ok2 := parseISODate(asOf)
	if !ok1 || !ok2 {
		return false
	}
	return asOfT.After(dueT)
}

func placeholderOrSafe(val, fallback string) string {
	s := safeText(val)
	if s == "" {
		return fallback
	}
	return s
}

// RenderVendorQuestionnaire renders the full 10-question plain-text vendor
// readiness questionnaire in English ("en") or Turkish ("tr") per spec 11 §3.
func RenderVendorQuestionnaire(p VendorQuestionnaireParams) string {
	lang := normalizeLang(p.Lang)
	product := placeholderOrSafe(p.ProductName, "<PRODUCT_NAME>")
	if product == "<PRODUCT_NAME>" && safeText(p.VendorName) != "" {
		product = safeText(p.VendorName)
	}
	contact := placeholderOrSafe(p.VendorContact, "<VENDOR_CONTACT>")
	system := placeholderOrSafe(p.SystemName, "<SYSTEM_NAME>")
	version := placeholderOrSafe(p.Version, "<VERSION>")
	due := placeholderOrSafe(p.DueDate, "<DUE_DATE>")
	sender := placeholderOrSafe(p.SenderName, "<SENDER_NAME>")
	company := placeholderOrSafe(p.CompanyName, "<COMPANY_NAME>")

	if lang == "tr" {
		return fmt.Sprintf(`Konu: Kuantum Sonrası Kriptografi (PQC) Hazırlık Sorgusu — %s

Merhaba %s,

%s kapsamındaki kriptografi geçiş planlamamız doğrultusunda,
%s (mevcut sürüm: %s) hakkında güncel ve doğrulanabilir
teknik bilgileri topluyoruz. Mümkünse destekleyici belge bağlantılarıyla
birlikte %s tarihine kadar yanıt vermenizi rica ederiz. "Henüz
planlanmadı" veya "bilinmiyor" yanıtları tamamen kabul edilebilir olup doğru
planlama yapmamıza yardımcı olacaktır.

1. Mevcut kriptografi:
   Ürün (a) TLS/SSH/VPN anahtar değişimi, (b) sertifika/imza, (c) belirteç
   (JWT/SAML) ve (d) durağan (saklanan) veri şifreleme / anahtar sarma (key
   wrapping) için hangi açık anahtar algoritmalarını, eğrilerini ve anahtar
   boyutlarını kullanmaktadır?

2. Hibrit anahtar değişimi (TLS 1.3 / SSH / IKEv2):
   Bugün hibrit kuantum sonrası anahtar değişimini (özellikle X25519MLKEM768
   veya SecP384r1MLKEM1024) destekliyor musunuz? Evet ise hangi sürümden beri
   ve varsayılan olarak açık mı yoksa isteğe bağlı mı? Hayır ise hedef sürüm
   tarihiniz nedir?

3. P-256 sertifika otoritesi (CA) ve kök hazırlığı (Aralık 2026 – Mart 2027):
   Ürün herkese açık TLS sertifikaları kullanıyor veya kök sertifika deposu
   barındırıyorsa, işletim sistemi ve tarayıcıların P-256 sertifika otoritesi
   (CA) ve kök anahtarları için açıkladığı güven kaldırma takvimine (Apple alt
   CA Aralık 2026 / yeni sertifika imzalama Ocak 2027 / tam CA engelleme Mart
   2027; Windows P-256 kökleri Şubat 2027; Chrome/Edge/Firefox CA anahtarları
   Mart 2027) hazırlığınızı doğruladınız mı?

4. İmza yol haritası (ML-DSA / SLH-DSA / LMS / XMSS):
   Kod/ürün yazılımı imzalama, API belirteçleri, açık anahtar altyapısı (PKI)
   veya belge imzalama için kuantum sonrası ya da bileşik (klasik ve kuantum
   sonrası imzanın birlikte kullanıldığı / composite) imza yol haritanız ve
   hedef tarihiniz nedir? Varsa boyut sınırı etkilerini (başlık/header,
   çerez/cookie, arabellek/buffer) belirtiniz.

5. Standartlar ve doğrulama durumu:
   Hangi kriptografi kütüphanesi/modül sürümleri kullanılıyor (OpenSSL,
   BoringSSL/AWS-LC, Go, JDK, .NET, HSM ürün yazılımı vb.)? PQC algoritmaları
   için güncel FIPS 140-3 (veya ulusal) doğrulama durumu nedir?

6. CycloneDX CBOM paylaşımı:
   CycloneDX 1.6 veya 1.7 biçiminde makine tarafından okunabilir bir
   Kriptografi Malzeme Listesi (CBOM) sağlayabiliyor musunuz?

7. Kripto çevikliği ve güncelleme mekanizması:
   Algoritmalar ve grup listeleri nasıl yapılandırılır ve güncellenir
   (yapılandırma dosyası, ürün yazılımı, SaaS yönetim paneli)? İleride bir
   zafiyet bulunursa algoritma ne kadar sürede değiştirilebilir?

8. Durağan (saklanan) veri ve yeniden sarma (re-wrap):
   Ürün müşteri verilerini veya yedekleri klasik açık anahtarlı sarma
   (ör. RSA-OAEP) ile şifreliyorsa, kesintisiz veya veri kayıpsız hibrit
   yeniden sarma destekleniyor mu?

9. Destek sonu (EoS / EOL):
   %s sürümünün destek sonu tarihi nedir? PQC/hibrit desteği mevcut
   sürüme geri taşınacak mı (backport), yoksa üst sürüme geçiş veya ek lisans
   gerekecek mi?

10. Güvenlik iletişim noktası:
    Kriptografi duyuruları, CVE bildirimleri ve teknik takip soruları için
    iletişim bilgilerinizi paylaşır mısınız?

Teşekkürler,
%s / %s
Not: Lockshift bir planlama ve teknik takip aracıdır; denetim, hukuki görüş veya
sertifikasyon değildir.
`, product, contact, system, product, version, due, version, sender, company)
	}

	return fmt.Sprintf(`Subject: Post-Quantum Cryptography (PQC) Readiness Inquiry — %s

Hello %s,

As part of our cryptography transition planning for %s, we are
collecting factual readiness information for %s (current version:
%s). Please reply by %s with supporting documentation links
where available. Answers marked "not yet planned" or "unknown" are completely
acceptable and help us plan accurately.

1. Current cryptography:
   Which public-key algorithms, curves, and key sizes does the product use for
   (a) TLS/SSH/VPN key exchange, (b) certificates/signatures, (c) tokens
   (JWT/SAML), and (d) data at rest encryption / key wrapping?

2. Hybrid key exchange (TLS 1.3 / SSH / IKEv2):
   Do you support hybrid post-quantum key exchange today (specifically
   X25519MLKEM768 or SecP384r1MLKEM1024)? If yes, since which version and is it
   enabled by default or opt-in? If not, what is your target release date?

3. P-256 CA and root readiness (December 2026 – March 2027):
   If the product uses public TLS certificates or embeds trust stores, have you
   verified readiness for the OS/browser distrust dates affecting P-256 CA keys
   (Apple subordinate CAs Dec 2026 / subscriber signing Jan 2027 / full CA
   block Mar 2027; Windows P-256 roots Feb 2027; Chrome/Edge/Firefox CA keys
   Mar 2027)?

4. Signature roadmap (ML-DSA / SLH-DSA / LMS / XMSS):
   What is your roadmap and target date for post-quantum or composite
   (classical + post-quantum combined) signatures for code/firmware signing,
   API tokens, PKI, or document signing? Please note any expected size-limit
   impacts (headers, cookies, buffers).

5. Standards and validation status:
   Which cryptographic library/module versions do you ship (e.g. OpenSSL,
   BoringSSL/AWS-LC, Go, JDK, .NET, HSM firmware)? What is the current
   FIPS 140-3 (or national) validation status for PQC algorithms?

6. CycloneDX CBOM availability:
   Can you provide a machine-readable Cryptography Bill of Materials (CBOM) in
   CycloneDX 1.6 or 1.7 format?

7. Crypto-agility and updates:
   How are cryptographic algorithms and group lists configured and updated
   (config file vs firmware vs SaaS control plane), and how quickly can an
   algorithm be swapped if a future flaw is discovered?

8. Data at rest and re-wrapping:
   If your product encrypts stored customer data or backups using classical
   public-key wrapping (e.g. RSA-OAEP), do you support hybrid re-wrapping
   without downtime or data loss?

9. End of support (EoS / EOL):
   What is the end-of-support date for version %s, and will PQC/hybrid
   support be backported or require a major upgrade/licence change?

10. Security contact:
    Who should we contact for cryptography advisories, CVEs, or follow-up
    questions?

Thank you,
%s / %s
Note: Lockshift is a planning and technical tracking tool, not an audit, legal
opinion, or certification.
`, product, contact, system, product, version, due, version, sender, company)
}
