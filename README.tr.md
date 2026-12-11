# NoskScan (`nosk`)

**Rust ile yazılmış, yetenek farkındalıklı bir ağ tarayıcısı. Önemli olduğunda
durum bilgili, olmadığında durum bilgisiz.**

Hızlı ve durum bilgisiz bir sweep, yanıt veren ana makineleri ve portları bulur;
yalnızca yükseltme (promotion) politikasını tetikleyen ana makineler derin
servis/sürüm ve işletim sistemi aşamasına yükseltilir. Her karar (verdict) motor
genelinde tek bir kanaldan akar; böylece kaynak (provenance) ve kanıt bilgisi
taşıyıcıdan bağımsız olarak tutarlı kalır.

[![CI](https://github.com/DexopT/NoskScan/actions/workflows/ci.yml/badge.svg)](https://github.com/DexopT/NoskScan/actions/workflows/ci.yml)
[![Release](https://github.com/DexopT/NoskScan/actions/workflows/release.yml/badge.svg)](https://github.com/DexopT/NoskScan/actions/workflows/release.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Rust 1.78+](https://img.shields.io/badge/rust-1.78%2B-orange.svg)](https://www.rust-lang.org/)

🇬🇧 [English version](README.md)

NoskScan, **yetkili** güvenlik testleri için hızlı ve modüler bir ağ keşif araç
setidir. Ayrıcalık gerektirmeyen asenkron connect/UDP tarayıcısını ham IPv4 paket
motoru, yerel Linux katman-2/ARP keşfi, ICMP echo keşfi, imzalı parmak izi
paketleri ve altı rapor biçimiyle birleştirir — hepsi tek bir `nosk` ikilisi
üzerinden.

Ardışık düzen keşif → **sweep** → **yükseltme (promotion)** → **derin aşama**
(servis/sürüm ve işletim sistemi algılaması yalnızca yükseltilen ana makineler
için) şeklindedir ve her aşama aynı yetenek farkındalıklı taşıyıcı katmanını
paylaşır. Yetenekler her zaman her arka uç tarafından açıkça bildirilir ve eksik
yetenekler sessiz bir emülasyon yerine açıklayıcı bir hata üretir.

> ⚠️ **NoskScan'i yalnızca sahibi olduğunuz veya test etmek için açık yazılı
> izniniz bulunan sistemlere karşı kullanın.** Yetkisiz port taraması, bulunduğunuz
> yargı bölgesinde yasa dışı olabilir. Bkz. [Güvenlik ve yasal](#security--legal).

---

## İçindekiler

- [Öne çıkanlar](#highlights)
- [Platform desteği](#platform-support)
- [Kurulum](#installation)
- [Hızlı başlangıç](#quick-start)
- [Tarama teknikleri](#scanning-techniques)
- [Ana makine keşfi](#host-discovery)
- [Servis ve sürüm algılama](#service-and-version-detection)
- [İşletim sistemi parmak izi tespiti](#os-fingerprinting)
- [Zenginleştirme](#enrichment)
- [WASM eklentileri](#wasm-extensions)
- [Yapay zekâ prob politikası](#ai-probe-policy)
- [Çıktı biçimleri](#output-formats)
- [Yapılandırma dosyası](#configuration-file)
- [İmzalı paketler](#signed-packs)
- [Mimari](#architecture)
- [Kalite kapıları ve test](#quality-gates-and-testing)
- [Sürüm süreci](#release-process)
- [Bilinen sınırlamalar ve yol haritası](#known-limitations-and-roadmap)
- [Sorun giderme](#troubleshooting)
- [Güvenlik ve yasal](#security--legal)
- [Katkıda bulunma](#contributing)
- [Lisans](#license)

---

<a id="highlights"></a>

## Öne çıkanlar

- **Yükseltme (promotion) hattı.** Birleşik bir `ScanVerdict` kanalı tek bir
  birleştiriciyi besler; yükseltme politikası
  (`--promote on-any-response|on-open-only|never`) hangi ana makinelerin yavaş
  servis/sürüm ve işletim sistemi probları alacağına karar verir.
  `--promote never` taramayı yalnızca sweep olarak tutar.
- **Tek bir trait arkasında birden çok taşıyıcı.** Asenkron işletim sistemi
  soketleri, ham IPv4 (`IPPROTO_RAW`) ve Linux `AF_PACKET` katman 2; her biri
  kesin `TransportCaps` değerlerini (raw, spoofing, layer-2, passive, batch size)
  bildirir.
- **Linux katman-2 ve ARP.** Yerel bir `AF_PACKET` arka ucu, keşif sırasında ARP
  komşu çözümlemesi ve MAC adresi toplama yapar; ARP üzerinden öğrenilen ana
  makineler MAC adreslerini her rapora taşır.
- **Platformlar arası ICMP keşfi.** macOS ve Linux üzerinde ayrıcalıklı ICMP echo
  keşfi; ayrıcalıklar kullanılamadığında otomatik TCP geri düşüşü.
- **Paket güdümlü servis/sürüm algılama.** İmzalı bir pakette gönderilen 50 prob
  ve 95 eşleşme kuralı; HTTP, TLS, SSH, FTP, SMTP, POP3, IMAP, veritabanları,
  mesaj aracıları, konteyner/orkestrasyon API'leri, uzak masaüstleri, X11 ve UDP
  DNS/NTP/SNMP/mDNS/SSDP kapsanır. Eşzamanlı (32 oturum), kesin/yumuşak güven
  düzeyi ve yanıt önbellekleme ile.
- **İşletim sistemi parmak izi tespiti.** Nmap tarzı 16 probdan oluşan bir set
  (SEQ/OPS/WIN/ECN, T1–T7, U1, IE) TTL/pencere/DF/IP-ID/MSS/seçenek
  sırası/dizi gözlemlerini çıkarır ve bunları Linux, Windows, BSD, macOS, Solaris,
  Android ve gömülü cihazları kapsayan **83 imzadan oluşan imzalı korpusla**
  eşleştirir.
- **Tarama sonrası zenginleştirme (isteğe bağlı).** Ortak ve yapılandırılabilir
  bir hız sınırlayıcı, gerçek ters DNS ve etkin tarama sonuçlarının üzerine asla
  yazmayan atfedilebilir bulgular sunan Shodan InternetDB, OSV ve Vulners
  sağlayıcıları.
- **WASM eklentileri (isteğe bağlı).** Manifest güdümlü, varsayılan olarak
  reddeden (deny-by-default) yeteneklere sahip gerçek bir wasmtime çalışma
  zamanı; yakıt (fuel)/bellek/duvar saati bütçeleri ve üç örnek modülle birlikte
  ayrı prob oluşturucu, algılayıcı ve dönüştürücü dikişleri.
- **Yapay zekâ prob politikası (isteğe bağlı).** ONNX Runtime çıkarımı, paketle
  birlikte gelen bir fixture modeli ve oturum önbellekleme ile 12 özellikli bir
  tarama durumu politikası; geri düşüş olarak sezgisel politika.
- **Akışlı raporlar.** Her çıktı hedefi, tamamlanan her ana makine kaydını yazar
  ve hemen boşaltır (`--buffer` tüm belgenin işlenmesini geri getirir); XML
  çıktısı CI'da Nmap DTD'sine göre doğrulanır.
- **Geniş taşıyıcı/teknik kapsamı.** Asenkron TCP/UDP, ham IPv4
  SYN/FIN/NULL/XMAS/ACK/UDP, **SCTP INIT**, **IP protokolü**, **idle/zombie** ve
  seçilebilir Linux `AF_PACKET` katman-2 taşıyıcısı (`--transport l2`); her arka
  uçta yeteneklerin açıkça düşürülmesiyle.
- **İmzalı harici veri.** İkili dosyaya hiçbir parmak izi regex'i, işletim sistemi
  imzası, port tablosu veya politika modeli derlenmez. Her şey SHA-256 özetli
  Ed25519 ile imzalanmış paketlerden gelir.
- **Altı rapor çıktı hedefi.** Normal metin, Nmap uyumlu XML, JSON-lines, CSV,
  CI için SARIF ve grep edilebilir çıktı; kaynak/kanıt bilgisi `--explain` ile
  eklenebilir.
- **Nmap dostu CLI.** `-sV`, `-O`, `-Pn`, `-T4`, `-p80,443`, `-oX -` ve açık bir alt
  komut olmadan Nmap tarzı çağrılar beklendiği gibi çalışır.
- **IPv6 hedef üretimi.** 6Scan, RGen ve PMAPD ön filtre algoritmaları
  `nosk tga` üzerinden kullanılabilir.
- **Sürüm için hazır.** Tek bir komut, macOS ve Linux için sürümlü tarball'lar,
  bağımsız ikililer ve SHA-256 sağlama toplamları üretir; bunlar otomatik olarak
  GitHub Releases'e eklenir.

---

<a id="platform-support"></a>

## Platform desteği

| Yetenek | macOS (arm64/x86_64) | Linux (x86_64/aarch64) | Windows |
| --- | --- | --- | --- |
| Asenkron TCP connect taraması | ✅ ayrıcalıksız | ✅ ayrıcalıksız | ✅ ayrıcalıksız |
| Asenkron UDP taraması | ✅ ayrıcalıksız | ✅ ayrıcalıksız | ✅ ayrıcalıksız |
| Ham IPv4 SYN/FIN/NULL/XMAS/ACK | ✅ root | ✅ root / `CAP_NET_RAW` | ❌ yalnızca async derleme |
| SCTP INIT / IP protokolü taramaları | ✅ root | ✅ root / `CAP_NET_RAW` | ❌ |
| Idle (zombie) taraması | ✅ root + zombie | ✅ root / `CAP_NET_RAW` + zombie | ❌ |
| ICMP echo keşfi | ✅ root | ✅ root / `CAP_NET_RAW` | ❌ |
| `AF_PACKET` katman-2: ARP keşfi + `--transport l2` taraması | ❌ (yalnızca Linux arka ucu) | ✅ root / `CAP_NET_RAW` | ❌ |
| Servis/sürüm algılama | ✅ TCP + UDP | ✅ TCP + UDP | ✅ |
| Etkin işletim sistemi parmak izi tespiti | ✅ ayrıcalıklı | ✅ ayrıcalıklı | ❌ (ham gerektirir) |
| AF_XDP taşıyıcısı | ❌ derlenmemiş | ❌ derlenmemiş | ❌ |
| Pasif yakalama (pcap) | ❌ derlenmemiş | ❌ derlenmemiş | ❌ |
| WASM eklenti çalışma zamanı | ⚠️ yalnızca ABI dikişi | ⚠️ yalnızca ABI dikişi | ⚠️ yalnızca ABI dikişi |
| ONNX yapay zekâ politikası | ⚠️ yalnızca sezgisel | ⚠️ yalnızca sezgisel | ⚠️ yalnızca sezgisel |

Derlemeler CI'da Ubuntu ve macOS üzerinde çalıştırılır ve
`x86_64-unknown-linux-gnu` ile `aarch64-unknown-linux-gnu` için çapraz
doğrulanır. Orijinal şartnameye karşı dürüst boşluk analizi için
[docs/roadmap.md](docs/roadmap.md) dosyasına bakın.

---

<a id="installation"></a>

## Kurulum

### Önceden derlenmiş sürüm çıktıları

Etiketlenmiş her sürüm, **hem macOS hem Linux** için ve her işletim sistemi
başına her iki mimari için şunları ekler:

- `noskscan-<version>-<target-triple>.tar.gz` — ikili, imzalı paketler, örnekler,
  README, lisans ve `VERSION`
- `nosk-<version>-<target-triple>` — bağımsız çalıştırılabilir dosya
- `*.sha256` — arşivlerin sağlama toplamları

Platformunuzla eşleşen dosyayı
[Sürümler sayfasından](https://github.com/DexopT/NoskScan/releases) indirin,
doğrulayın ve `nosk`'u `PATH`'inize koyun:

```sh
# Example: macOS arm64
curl -LO https://github.com/DexopT/NoskScan/releases/latest/download/noskscan-0.4.0-aarch64-apple-darwin.tar.gz
shasum -a 256 -c noskscan-0.4.0-aarch64-apple-darwin.tar.gz.sha256
tar -xzf noskscan-0.4.0-aarch64-apple-darwin.tar.gz
sudo install -m 0755 noskscan-0.4.0-aarch64-apple-darwin/bin/nosk /usr/local/bin/nosk
nosk --version
```

### Kaynaktan derleme

Gereksinimler: kararlı Rust (çalışma alanında `rust-version = "1.78"`), bir C
bağlayıcısı ve varsayılan derleme için `libc` dışında sistem kütüphanesi
gerekmez.

```sh
git clone https://github.com/DexopT/NoskScan.git
cd NoskScan
cargo build --release --locked
./target/release/nosk --version
```

İkili dosya `target/release/nosk` konumuna yazılır.

### Özellik bayrakları

Varsayılan derleme, neleri çalıştırabildiği konusunda bilinçli olarak dürüsttür:

| Özellik | Varsayılan | Neyi etkinleştirir |
| --- | --- | --- |
| `raw` | ✅ | Ham IPv4 paket taşıyıcısı (SYN/FIN/NULL/XMAS/ACK), spoofing |
| `async` | ✅ | Tokio TCP connect / UDP taraması |
| `enrich` | ❌ | Tarama sonrası Shodan/OSV/Vulners zenginleştirmesi (bir TLS HTTP istemcisi bağlar) |
| `ai` | ❌ | Prob politikası dikişi: varsayılan olarak sezgisel politika |
| `onnx` | ❌ | `ai` özelliğini + ONNX Runtime çıkarımını etkinleştirir (`--ai-policy`) |
| `wasm` | ❌ | wasmtime çalışma zamanı, yetenek bağlayıcısı ve üç uzantı dikişi |
| `afxdp` | ❌ | AF_XDP sıfır kopyalı arka uç (0.5.0) |
| `passive` | ❌ | Pasif yakalama arka ucu (0.5.0) |

`nosk --version` derlenmiş özellik kümesini yazdırır, örneğin:

```console
$ nosk --version
nosk 0.4.0 (features: raw,async)
```

Minimal derleme desteklenmeye devam eder ve CI'ın doğruladığı derleme budur:

```sh
cargo build --release --locked --no-default-features --features async,raw
```

### 0.4.0'da eklenenler

- **WASM çalışma zamanı**: wasmtime destekli yetenek bağlayıcısı, ayrı prob
  oluşturucu / algılayıcı / dönüştürücü dikişleri, bütçeler ve örnek modüller.
- **ONNX politikası**: 12 özellikli durum, ONNX Runtime çıkarımı, fixture modeli
  ve motor döngüsünde uygulama.
- Önceki 0.3.x: işletim sistemi parmak izi tespiti (16 prob, 83 imza),
  SCTP/IP protokolü/idle taraması, zenginleştirme sağlayıcıları, DTD ile
  doğrulanan akışlı raporlar, Windows CI.

Motor tarafındaki derin aşama hâlâ CLI içinde çalışır (prob paketinin sahibi
CLI'dır); `nosk-core` yükseltmeleri ve eksiksiz sweep sonuçlarını yayar. Kalan
kesin boşluklar için [docs/roadmap.md](docs/roadmap.md) dosyasına bakın.

### Bir sürümü yerel olarak paketleme

`scripts/package.sh`, geçerli ana makine veya açıkça belirtilen bir hedef için bir
sürümü derler, hazırlar, doğrular ve arşivler:

```sh
./scripts/package.sh                       # host triple
./scripts/package.sh --target x86_64-unknown-linux-gnu
./scripts/package.sh --out /tmp/dist       # custom output directory
```

`dist/` altındaki çıktı: sürümlü bir tarball, bağımsız bir `nosk` ikilisi ve bir
SHA-256 sağlama toplamı dosyası.

### Statik Linux ikilisi (musl)

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
```

macOS'ten çapraz derleme (Docker veya `cargo-zigbuild`) ve Linux ayrıcalık
kurulumu [docs/linux.md](docs/linux.md) içinde belgelenmiştir.

---

<a id="quick-start"></a>

## Hızlı başlangıç

```sh
# 1. Verify the signed fingerprint packs ship intact.
nosk packs verify

# 2. Fast scan of the 100 most common ports (no discovery, connect scan).
nosk scan 127.0.0.1 -F --skip-discovery -T4 -s connect

# 3. Explicit ports; service/version detection runs automatically on open ports.
nosk scan 192.0.2.10 -p 22,80,443 -s connect

# 4. Include closed/filtered ports in the report (open-only is the default).
nosk scan 192.0.2.10 -p 22,80,443 -s connect --show-all-ports

# 4b. Promotion policy: deep probes only for hosts that fire the rule.
nosk scan 192.0.2.0/24 -p 22,80,443 --promote on-open-only
nosk scan 192.0.2.10 -p 22,80,443 --promote never   # sweep only

# 5. Nmap style is accepted; the `scan` subcommand is optional.
nosk -sV -Pn -T4 -p80,443 192.0.2.10 -oX -

# 6. JSON-lines to a file, then explain a stored record.
nosk scan 192.0.2.10 -p top:100 -o json --output-file scan.jsonl
nosk explain scan.jsonl --host 192.0.2.10 --port 80

# 7. SARIF for CI gating.
nosk scan 192.0.2.10 -p 22,80,443 -o sarif --output-file scan.sarif

# 8. Discovery only.
nosk discover 192.0.2.0/24 --discovery tcp
sudo nosk discover 192.168.1.0/24 --discovery arp   # Linux layer-2 + MACs

# 9. Raw SYN scan (root / CAP_NET_RAW).
sudo nosk scan 192.0.2.10 -p 1-1024 -s syn -e en0

# 9b. SCTP INIT and IP-protocol scans (raw).
sudo nosk scan 192.0.2.10 -p 1024-4096 -s sctp
sudo nosk scan 192.0.2.10 -s ip-proto

# 9b2. Layer-2 scanning over AF_PACKET (Linux, root/CAP_NET_RAW).
sudo nosk scan 192.0.2.10 -p 22,80,443 -s syn --transport l2 -e eth0

# 9c. Active OS fingerprinting of promoted hosts (raw).
sudo nosk scan 192.0.2.10 -p 22,80,443 -s syn --os --promote on-open-only

# 9c2. Idle (zombie) scan; the zombie must have a predictable IP-ID.
sudo nosk scan 192.0.2.10 -p 22,80,443 -s idle --zombie 192.0.2.50

# 9d0. WASM detector/transformer/scanner extensions (build with --features wasm).
nosk scan 192.0.2.10 -p 22,80,443 --wasm examples/wasm --script http-title --script redact-rfc1918

# 9d1. ONNX probe policy (build with --features onnx).
nosk scan 192.0.2.0/24 -p top:100 --ai-policy packs/rl-policies/policy.onnx

# 9d. Post-scan enrichment (build with --features enrich).
nosk scan 192.0.2.10 -p 22,80,443 --enrich shodan --enrich-rate 1

# 10. IPv6 target generation, optionally followed by a scan.
nosk tga 2001:db8::/32 --seed 2001:db8::1 --count 64
nosk tga 2001:db8::/32 --seed 2001:db8::1 --scan -p top:100
```

---

<a id="scanning-techniques"></a>

## Tarama teknikleri

| Teknik | Bayrak / yapılandırma | Arka uç | Notlar |
| --- | --- | --- | --- |
| TCP connect | `-s connect` (`-sT`) | async | Ayrıcalıksız, tam TCP el sıkışması |
| UDP | `-s udp` | async, raw, L2 | ICMP hata eşleştirmesi; ham/L2 veri birimleri (datagram) üretir |
| SYN | `-s syn` (`-sS`) | raw IPv4 | Yarı açık, durum bilgisiz eşleştirme |
| FIN | `-s fin` (`-sF`) | raw IPv4 | RFC'ye uygun `open\|filtered` |
| NULL | `-s null` (`-sN`) | raw IPv4 | TCP bayrağı yok |
| XMAS | `-s xmas` (`-sX`) | raw IPv4 | FIN+PSH+URG |
| ACK | `-s ack` (`-sA`) | raw IPv4 | Güvenlik duvarı haritalaması; asla "open" değil |
| SCTP INIT | `-s sctp` (`-sY`) | raw IPv4 | INIT-ACK → açık, ABORT → kapalı, sessizlik → filtrelenmiş |
| IP protokolü | `-s ip-proto` (`-sO`) | raw IPv4 | Protokole ulaşılamıyor → kapalı; herhangi bir yanıt → açık |
| Idle (zombie) | `-s idle` (`-sI`) + `--zombie <IP>` | raw IPv4 | IP-ID farkı: +1 kapalı, +2 açık, aksi hâlde gürültü/filtrelenmiş |

Ham teknikler, hedef/port çifti başına bir probu durum bilgisiz eşleştirme
deposu üzerinden çalıştırır; TTL geçersiz kılmalarını, parçalanmayı, sahte
(spoofed) kaynak adreslerini ve kaynak portu geçersiz kılmalarını dikkate alır.
Ham tarama **yalnızca IPv4** içindir.

---

<a id="host-discovery"></a>

## Ana makine keşfi

Keşif modu `--discovery <mode>` ile seçilir (ayrıca `nosk discover`):

| Mod | Davranış |
| --- | --- |
| `arp` | Linux `AF_PACKET` yayın ARP; MAC'leri yakalar. ICMP'ye, ardından TCP'ye geri düşer |
| `icmp` | Ham ICMP echo; ayrıcalıksız olduğunda TCP'ye geri düşer |
| `tcp` | Yaygın portlara connect denemeleri (`--discovery-ports` ile yapılandırılabilir) |
| `udp` | TCP'den sonra UDP takviyesi |
| `all` (varsayılan) | ARP (Linux, ayrıcalıklı) → ICMP (ayrıcalıklı) → kalan hedefler için TCP |
| `none` | Keşfi atlayın ve her hedefi tarayın |

ARP/ICMP keşfi root veya `CAP_NET_RAW` gerektirir. Linux ayrıcalıkları euid 0
**veya** etkin `CAP_NET_RAW` biti üzerinden algılanır; böylece `setcap` ile
kurulmuş bir ikili sudo olmadan çalışır:

```sh
sudo setcap cap_net_raw+ep /usr/local/bin/nosk
```

Keşif sonuçları, arka ucun gözlemleyebildiği yerlerde MAC adresini içerir ve
`nosk discover` MAC'leri hem metin hem de JSON çıktısında yazdırır.

---

<a id="service-and-version-detection"></a>

## Servis ve sürüm algılama

Algılama her port taramasından sonra otomatik olarak çalışır (devre dışı bırakmak
için `--no-service-detect`; zorla açmak için `--service-detect` / `-sV`). Tamamen
veri güdümlüdür:

1. Her **açık** TCP/UDP portu için imzalı servis paketinde `(port, protocol)` ile
   probları arayın.
2. Pakette bir port için TCP probu yoksa genel yedekleri deneyin: bir NULL
   banner okuması, bir HTTP isteği ve bir TLS ClientHello.
3. Yanıtları, ürünler/sürümler için `$1`–`$9` yakalama ikamesi içeren sıralı
   regex kurallarıyla eşleştirin.
4. Kesin eşleşmeleri hemen raporlayın; yumuşak eşleşmeleri yalnızca kesin
   eşleşme bulunamazsa saklayın. Güven düzeyi belirli kesin eşleşmeler için 100,
   genel kesin eşleşmeler için 90 ve yumuşak/bilgilendirici eşleşmeler için
   55'tir.
5. Gereksiz işi ve probları önlemek için regex'leri ve özdeş yanıtları tarama
   boyunca önbelleğe alın.

Gönderilen paket, en yaygın internet servisleri, TLS ile sarılmış uç noktalar,
veritabanı el sıkışmaları, konteyner API'leri (Docker, Kubernetes),
Elasticsearch/Kibana, uzak masaüstü, X11 ve UDP DNS/NTP/SNMP/mDNS/SSDP dahil
olmak üzere **50 prob / 95 eşleşme kuralı** içerir. Algılama, sınırlı 32
oturumluk bir semaforla eşzamanlıdır; böylece geniş taramalar hızlı kalır.

Örnek:

```console
$ nosk scan 192.0.2.10 -p 22,80,443 -s connect
Nosk scan report for 192.0.2.10
Host is UP (3 open ports)
22/tcp   open  ssh   OpenSSH 9.6p1                   (4ms)
80/tcp   open  http  nginx 1.24.0                    (5ms)
443/tcp  open  https TLS                             (6ms)
```

---

<a id="os-fingerprinting"></a>

## İşletim sistemi parmak izi tespiti

`--os`, yükseltme derin aşamasından sonra yalnızca yükseltilen ana makineler için
çalışır:

1. Ayrıcalıklı bir ana makinede **etkin set**, 16 Nmap tarzı probu
   (TSEQ SEQ/OPS/WIN/ECN, T1–T7, U1, IE) gönderir ve yanıt başına gözlemleri
   çıkarır: TTL, TCP penceresi, DF, IP-ID, MSS, TCP seçenek sırası, zaman
   damgaları, bayraklar, dizi/onay numaraları ve ICMP tür/kod.
2. Gözlemler imzalı `packs/os.nosk` korpusuyla (**83 imza**, doğruluk 60–98)
   eşleştirilir ve en yüksek doğruluklu eşleşme `HostResult.os` olur.
3. Ayrıcalıksız çalıştırmalar, port sonuçlarında zaten bulunan TTL/pencere
   gözlemlerine geri düşer ve ardından sıfır eşleşmeyi dürüstçe bildirir.

Etkin parmak izi tespiti yalnızca IPv4 içindir ve TCP port 80 ile UDP 33434'ü
hedefler; açık TCP portu olan ana makineler en zengin imzaları verir, ancak kapalı
port RST'leri ve ICMP hâlâ TTL/pencere eşleşmeleri üretir. İmza korpusu harici
veridir — onu `xtask` ve imzalı paketler üzerinden genişletin, asla analizci
kodunda değil.

---

<a id="enrichment"></a>

## Zenginleştirme

Zenginleştirme, derin aşamadan sonra ve raporlamadan önce çalışır. İsteğe bağlıdır
(opt-in): `--features enrich` ile derleyin (sürüm ikilileri, bir TLS HTTP istemcisi
bağladığı için bunu varsayılan olarak etkinleştirmez).

```sh
nosk scan 192.0.2.10 -p 22,80,443 --enrich shodan
nosk scan 192.0.2.0/24 -p top:100 --enrich shodan --enrich osv --enrich-rate 2
```

| Sağlayıcı | Girdi | Ekledikleri | Anahtar |
| --- | --- | --- | --- |
| `shodan` | hedef IPv4 | pasif port gözlemleri, ana makine adları, CPE/güvenlik açığı bulguları (InternetDB, anahtarsız) | yok |
| `osv` | servis CPE + sürüm | CVE bulguları (`kind: "vuln"`) | yok |
| `vulners` | servis CPE + sürüm | CVE bulguları | `NOSK_VULNERS_API_KEY` |

- İstekler `--enrich-rate` (varsayılan 1.0 istek/s) ile hız sınırlanır ve 10 sn'lik
  bir zaman aşımıyla sınırlandırılır; tek tek sağlayıcı hataları günlüğe kaydedilir
  ve raporu asla iptal etmez.
- Zenginleştirilmiş alanlar atfedilebilirdir (`PassiveObservation.source`,
  `ScriptFinding.name`) ve etkin portların, servislerin veya işletim sistemi
  eşleşmelerinin **üzerine asla yazmaz**. Pasif gözlemler `HostResult.passive`
  içinde yaşar.
- Ters DNS zenginleştirmesi, `hostname` alanını yalnızca keşif zaten bir değer
  sağlamadıysa doldurur.

---

<a id="wasm-extensions"></a>

## WASM eklentileri

wasmtime çalışma zamanını bağlamak için `--features wasm` ile derleyin. Modüller,
yanında `<name>.manifest.toml` eşlik dosyası bulunan `.wasm` (geliştirme için
`.wat`) dosyalarıdır; modüller `--wasm <DIR>` (yinelenebilir), `$NOSK_SCRIPT_DIR`
veya `packs/scripts/` üzerinden keşfedilir.

```sh
# List loaded modules and their seams/capabilities.
nosk script list

# Apply detectors and transformers after the deep phase.
nosk scan 192.0.2.10 -p 22,80,443 --wasm examples/wasm --script http-title
```

Çalışma zamanı, manifestte bildirilen yetenekleri
(`network = ["tcp"|"udp"|"dns"|"icmp"]`, `fs`, `secrets`, `intrusive`)
**örnekleme** (instantiation) anında zorunlu kılar. Verilmemiş bir ana makine
işlevini içe aktaran modül, herhangi bir komut yürütülmeden önce başarısız olur.
Varsayılan bütçeler 100M yakıt (fuel), 64 MiB bellek, algılayıcı/dönüştürücü için
5 sn duvar saati ve prob oluşturucular için 30 sn'dir; giriş noktaları ve JSON
ABI'si `crates/nosk-wasm` içinde belgelenmiştir; örnekler
[`examples/wasm/`](examples/wasm/README.md) altındadır.

- **Prob oluşturucu (probe builder)** (`build`): yük baytlarını + TCP
  bayraklarını döndürür. Yalnızca manifestinde `priority > 100` olan modüller
  yerleşik probları geçersiz kılar; ham motor dağıtım sırasında bunlara başvurur.
- **Algılayıcı (detector)** (`detect`): bir port sonucu alır ve
  `HostResult.scripts` bulgularını ekler.
- **Dönüştürücü (transformer)** (`transform`): raporlamadan önce uygulanan alan
  yamalarını (adres, MAC, ana makine adı, servis/banner gizleme) döndürür.

<a id="ai-probe-policy"></a>

## Yapay zekâ prob politikası

ONNX Runtime'ı bağlamak için `--features onnx` ile derleyin (yalnızca `ai`
derlemesi sezgisel politikayı içerir). `--ai-policy <model.onnx>`, belgelenmiş
sözleşmeye sahip bir model yükler: girdi `[1,12]` tarama durumu özellikleri,
çıktı `[1,N]` eylem logitleri. Oturum önbelleğe alınır ve paylaşılır; motor
asenkron dağıtım sırasında politikayı periyodik olarak değerlendirir ve geri
çekilme, azaltılmış eşzamanlılık, teknik değişiklikleri veya durma uygular. Model
yokken sezgisel politika çalışır ve `--mutate <0-3>` yük mutasyonunu denetler.

Küçük bir fixture modeli
[`packs/rl-policies/policy.onnx`](packs/rl-policies/) konumunda birlikte gelir;
`packs/rl-policies/generate_policy.py` tarafından yeniden üretilebilir biçimde
oluşturulur ve eylem eşlemesi `policy.json` içinde bulunur.

```sh
nosk scan 192.0.2.0/24 -p top:100 --ai-policy packs/rl-policies/policy.onnx
```

---

<a id="output-formats"></a>

## Çıktı biçimleri

| Çıktı hedefi | Bayrak | Açıklama |
| --- | --- | --- |
| Normal | `-o normal` (varsayılan) | İnsan tarafından okunabilir rapor |
| XML | `-o xml` / `-oX file.xml` | Yapılandırılmış `<service>`/`<cpe>` öğeleriyle Nmap uyumlu `<nmaprun>` |
| JSON-lines | `-o json` / `--json` | Satır başına bir JSON nesnesi; `nosk explain` tarafından tüketilebilir |
| CSV | `-o csv` | Sabit sütunlar: ip, hostname, port, proto, state, service, product, version, rtt, mac, os |
| SARIF | `-o sarif` / `-oS` | CI güvenlik entegrasyonu |
| Grepable | `-o grep` / `-oG` | Ana makine başına tek satır Nmap tarzı çıktı |

Çıktı hedefleri varsayılan olarak artımlı biçimde akar: her ana makine kaydı,
kullanılabilir olur olmaz yazılır ve boşaltılır. Bir tüketici okumadan önce tam bir
belgeye ihtiyaç duyuyorsa `--buffer` geçin. XML çıktı hedefi, test paketinde
(`tests/fixtures/nmap.dtd`) bulunan Nmap DTD'sine göre doğrulanır.

Raporlar varsayılan olarak **yalnızca açık portları** gösterir; kapalı ve
filtrelenmiş durumları korumak için `--show-all-ports` geçin. `--explain`, kanıt
türü dahil olmak üzere kaynak (provenance) ve yanıt kanıtı ekler: **ham
taşıyıcıda** her kararı belirleyen tam paket baytlarını gösterir
(`evidence=captured`); **asenkron taşıyıcıda** ise sistem çağrısından türetilen
kararı gösterir (`evidence=synthetic(connect)` veya
`evidence=synthetic(sendto/recv)`), çünkü belirleyici paket işletim sistemi
tarafından tüketilir ve tarayıcıya hiç ulaşmaz. `--output-file <path>` (veya
Nmap'in `-oX file`, stdout için `-oX -`) kullanın.

---

<a id="configuration-file"></a>

## Yapılandırma dosyası

`--config <file>` ile bir TOML yapılandırması yükleyin; CLI bayrakları dosya
değerlerini geçersiz kılar:

```toml
targets = ["192.0.2.0/28"]
ports = "22,80,443,8000-8100"

[timing]
template = "T4"
initial_rtt = "500ms"
max_rtt = "5s"
parallelism = 256
retries = 1

[discovery]
mode = "tcp"

[output]
sinks = ["normal", "json"]
```

Şema, `crates/nosk-common/src/config.rs` içindeki `ScanConfig` yapısını yansıtır;
tam bir örnek için [examples/noskscan.toml](examples/noskscan.toml) dosyasına
bakın.

Her CLI bayrağının belgelenmiş bir çalışma zamanı tüketicisi vardır
(`crates/nosk-cli/src/lib.rs` içindeki `every_cli_flag_has_a_consumer` tarafından
zorunlu kılınır). 0.1.1'de işlevsiz `--decoy` / `--decoy-ratio` bayrakları
kaldırıldı: hiç gerçekleşmeyen bir tarama şekillendirmesini ima ediyorlardı.
`--ttl`, `--tos`, `--fragment`, `--ip-id`, `--source-port`, `--no-randomize` ve
`--seed` ham motora bağlanmıştır.

---

<a id="signed-packs"></a>

## İmzalı paketler

Parmak izi verileri ikili dosyada değil, imzalı harici paketlerde yaşar:

- `packs/service.nosk` — servis probları, eşleşme kuralları ve `top:N` port
  tablosu
- `packs/os.nosk` — işletim sistemi imzaları
- `packs/manifest.toml` — güvenilen Ed25519 açık anahtarları

Paketler `NOSKPK01` konteynerini kullanır: gövdenin SHA-256'sını ve bir Ed25519
imzasını içeren bir TOML başlığı, ardından bir bincode gövdesi. `PackLoader`,
paketi seriden çözmeden önce özeti ve imzayı doğrular.

```sh
nosk packs list                  # list and inspect headers
nosk packs verify                # verify every pack
nosk packs show packs/service.nosk
cargo run -p xtask -- packs      # regenerate signed packs (dev workflow)
nosk packs keygen --dir mypack   # create a new signing key + manifest
```

`--allow-unsigned-packs` yerel geliştirme için kullanılabilir ve bir uyarı
kaydeder. `packs/src/` altındaki insan tarafından okunabilir kopyalar, ikili
konteynerleri açmadan incelemeyi mümkün kılar.

---

<a id="architecture"></a>

## Mimari

Katı bir bağımlılık yönüyle on bir kütüphane crate'i artı CLI ikilisi:

| Crate | Sorumluluk |
| --- | --- |
| `nosk-common` | Yapılandırma, alan tipleri, hatalar, günlükleme, metrikler |
| `nosk-transport` | `Transport` trait'i, asenkron soketler, ham IPv4, Linux `AF_PACKET` L2/ARP, ICMP keşfi, arayüz numaralandırma/bağlama |
| `nosk-core` | Planlayıcı, zamanlayıcı, eşleştirme depoları, birleşik karar kanalı, yükseltme hattı, asenkron/ham motorlar, keşif |
| `nosk-probes` | Servis/sürüm algılama ve işletim sistemi imza eşleştirme |
| `nosk-packs` | İmzalı paket biçimi, Ed25519 doğrulaması, yükleyici |
| `nosk-report` | Normal, XML, JSON-lines, CSV, SARIF ve grep çıktı hedefleri |
| `nosk-tga` | 6Scan, RGen ve PMAPD IPv6 hedef üretimi |
| `nosk-ai` | Sezgisel politika, yük mutasyonu, protokol seçimi, trafik taklidi |
| `nosk-wasm` | Kararlı WASM eklenti ABI dikişi |
| `nosk-enrich` | Tarama sonrası zenginleştirme sağlayıcı dikişi |
| `nosk-cli` | `nosk` ikilisi |
| `xtask` | Paket üretimi ve yerel kalite kapısı otomasyonu |

**Tartışmasız değişmezler:** yetenek farkındalıklı taşıyıcılar (sessiz bozulma
yok), birbirinin yerine geçebilen durum bilgili/durum bilgisiz eşleştirme
depoları, imzalı harici veri ve tek uzantı ABI'si olarak WASM. Veri akışı ve
ayrıntılar için [docs/architecture.md](docs/architecture.md) dosyasına bakın.

Veri akışı: hedef genişletme → keşif (ARP/ICMP/TCP/UDP) → prob dağıtımı ve
eşleştirme → servis/sürüm algılama → raporlama.

---

<a id="quality-gates-and-testing"></a>

## Kalite kapıları ve test

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --locked
cargo build --release --locked --no-default-features --features async,raw
cargo run -p xtask -- packs && ./target/release/nosk packs verify
```

Test paketi 142 test içerir: paket/sağlama toplamı/ARP/eşleştirme mantığı, paket
ayrıştırma ve imzalama, yapılandırma ayrıştırma, rapor çıktı hedefleri, keşif
planlaması ve geri düşüşler için birim testlerinin yanı sıra connect taramaları ve
servis algılama için loopback entegrasyon testleri. Hiçbir test root, Linux veya
harici ağ erişimi gerektirmez; yalnızca Linux'a özgü çalışma zamanı yolları
kapılanmış/`#[ignore]` edilmiştir.

Linux çapraz derleme kontrolleri (hedefler kurulu herhangi bir ana makineden):

```sh
cargo check --workspace --all-targets --target x86_64-unknown-linux-gnu
cargo check --workspace --all-targets --target aarch64-unknown-linux-gnu
```

---

<a id="release-process"></a>

## Sürüm süreci

Sürümler [`.github/workflows/release.yml`](.github/workflows/release.yml)
tarafından etiket güdümlü olarak yönetilir:

1. `v*` ile eşleşen bir etiket gönderin (örneğin
   `git tag v0.4.0 && git push origin v0.4.0`).
2. CI, **macOS arm64**, **macOS x86_64**, **Linux x86_64** ve **Linux arm64**
   (`gcc-aarch64-linux-gnu` çapraz derlemesi) için sürüm ikilileri oluşturur.
3. Her iş bir tarball, bağımsız bir ikili ve bir SHA-256 sağlama toplamı
   paketler.
4. Bir GitHub Release oluşturulur ve **dört ikili/arşivin tümü otomatik olarak
   eklenir**. `workflow_dispatch`, yayımlamadan derlemeyi deneme amaçlı
   çalıştırmak için kullanılabilir.

Yerel paketleme aynı betiği kullanır:

```sh
./scripts/package.sh --target aarch64-apple-darwin
./scripts/package.sh --target x86_64-unknown-linux-gnu
```

---

<a id="known-limitations-and-roadmap"></a>

## Bilinen sınırlamalar ve yol haritası

NoskScan, nelerin uygulandığı ve uygulanmadığı konusunda dürüsttür. Kaynak
bağlantılı tam boşluk analizi [docs/roadmap.md](docs/roadmap.md) içinde yer alır.
Başlıca maddeler:

- **Yükseltme hattı**: 0.2.0 itibarıyla uçtan uca bağlanmıştır (birleşik karar
  kanalı, ana makine başına yükseltme olayları, derin aşama kapılaması). Kalan
  borç: derin aşama hâlâ bir `StatefulStore` destekli paket yolu yerine asenkron
  işletim sistemi soketlerini kullanıyor ve `ScanPhase::Deep` ayrılmış ancak henüz
  yayımlanmıyor.
- **AF_XDP ve pasif pcap**: bildirilen özellik bayrakları var, derlenmiş arka uç
  yok.
- **WASM ve ONNX isteğe bağlıdır**: sürüm ikilileri varsayılan özelliklerle
  (`raw,async`) derlenir ve wasmtime veya ONNX Runtime bağlamaz; etkinleştirmek
  için `--features wasm`/`--features onnx` ile derleyin. ONNX politika
  değerlendirmesi asenkron dağıtım döngüsüne bağlanmıştır; ham sweep yalnızca
  sezgisel politikayı kullanır.
- **Motor tarafındaki derin aşama**: yükseltmeler CLI tarafından tüketilir ve
  `ScanPhase::Deep` ayrılmış ancak yayımlanmıyor; derin yol hâlâ
  `StatefulStore` güdümlü paketler yerine asenkron işletim sistemi soketlerini
  kullanır.
- **Zenginleştirme**: isteğe bağlı `enrich` özelliğinin arkasında uygulandı;
  Vulners `NOSK_VULNERS_API_KEY` gerektirir. İmzalı bir güvenlik açığı paketi
  (`vuln.nosk`) bu sürümün parçası değildir — sağlayıcılar canlı API'leri sorgular.
- **Tarama taşıyıcısı olarak katman-2**: `L2Transport` ARP keşfini destekler;
  motor onu henüz port taraması için seçmez.
- **Kıyaslamalar**: permütasyon verimi, durum bilgili depo döngüleri, yükseltme
  politikası, /8 sınırlı bellek kabul testi ve 100k ana makine çıktı hedefi verimi
  mevcuttur; 1M pps AF_XDP/ham paket hızı kıyaslamaları hâlâ AF_XDP arka ucunu
  gerektirir.

`AF_PACKET`/ARP/ICMP için Linux çalışma zamanı davranışı CI'da derleme ile
doğrulanır ancak bu geliştirme ortamında fiziksel Linux donanımında
çalıştırılmamıştır; [docs/linux.md](docs/linux.md) içindeki kontrol listesine
bakın.

---

<a id="troubleshooting"></a>

## Sorun giderme

| Belirti | Neden / çözüm |
| --- | --- |
| `insufficient privileges for raw transport` | `sudo` ile çalıştırın veya `CAP_NET_RAW` verin (Linux'ta `setcap cap_net_raw+ep <path>`) |
| `no route to ... on interface` (L2) | Hedef bağlantı dışındadır ve seçilen arayüz için varsayılan ağ geçidi yok |
| ARP keşfi TCP'ye geri düşüyor | Linux'ta değil, arayüzde MAC/IPv4 yok veya ayrıcalıklar eksik |
| `service pack unavailable` | Depodan çalıştırın veya `--packs-dir` ile imzalı paketler içeren bir dizini gösterin |
| `top:N requires a signed service pack` | `top:N` için `packs/service.nosk` gerekir; `cargo run -p xtask -- packs` çalıştırın |
| Boş/anormal servis adları | Algılama en iyi çaba esaslıdır; ikiliyi değil imzalı paketi ayarlayın |
| macOS güvenlik duvarı ham yanıtları düşürüyor | Sistem Ayarları → Ağ bölümünde terminale/ikiliye izin verin veya connect taramaları kullanın |

Günlükleme: `-v` ayrıntı düzeyini artırır, `--explain` rapora kanıt ekler,
`--no-color` ANSI rengini devre dışı bırakır.

---

<a id="security--legal"></a>

## Güvenlik ve yasal

- **Yalnızca sahibi olduğunuz veya test etmek için açık yazılı izniniz bulunan ana
  makineleri tarayın.** Yetkisiz tarama bilgisayar kötüye kullanım yasalarını,
  bulut hizmet şartlarını ve ağ politikalarını ihlal edebilir.
- Ham soketler yükseltilmiş ayrıcalıklar gerektirir. Platformunuz destekliyorsa
  root olarak çalıştırmak yerine `CAP_NET_RAW` tercih edin.
- İmzalı paketler kullanımdan önce doğrulanır; üretimde doğrulamayı devre dışı
  bırakmayın. Deponun geliştirme imzalama tohumu (seed) commit edilmez.
- Güvenlik sorunlarını [SECURITY.md](SECURITY.md) içinde açıklandığı şekilde özel
  olarak bildirin. Güvenlik açıkları için herkese açık issue açmayın.

---

<a id="contributing"></a>

## Katkıda bulunma

Issue'lar ve pull request'ler memnuniyetle karşılanır. PR açmadan önce iş akışı,
kod stili ve zorunlu kalite kapıları için lütfen
[CONTRIBUTING.md](CONTRIBUTING.md) dosyasını okuyun. Bu proje
[Contributor Covenant](https://www.contributor-covenant.org/) davranış
kurallarına uyar: saygılı ve yapıcı olun.

---

<a id="license"></a>

## Lisans

**Apache License, Version 2.0** kapsamında lisanslanmıştır. Tam metin için
[LICENSE](LICENSE) dosyasına bakın. Katkıda bulunarak, katkılarınızın aynı
koşullar altında lisanslandığını kabul edersiniz.

Telif Hakkı © 2026 NoskScan katkıda bulunanları.
