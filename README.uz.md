# Milliy Kiberxavfsizlik Hisobot Konnektori

**O'zbekcha** · [English](README.md)

Tashkilot standartlashtirilgan xavfsizlik findinglarini milliy kiberxavfsizlik
platformasiga (UzCORE) topshirish uchun foydalanadigan hisobot konnektorining
namunaviy (reference) amalga oshirilishi.

> ### Namunaviy amalga oshirish — 2-bo'limni o'qing
>
> Ushbu dastur, avvalo, **tashkilot UzCORE ga qanday ulanishi va unga
> ma'lumot yetkazishini ko'rsatish** uchun yaratilgan. U namuna va ishlaydigan boshlang'ich nuqta sifatida, **hech qanday kafolatsiz** taqdim etiladi.
> Mualliflar ham, UzCORE ham yetkazib berish uchun, yuborilgan ma'lumotning
> to'g'riligi yoki to'liqligi uchun, hamda undan foydalanish natijasida yuzaga
> keladigan har qanday oqibat uchun javobgar emas.
> [2-bo'lim, Qamrov, holat va javobgarlikdan voz kechish](#2-qamrov-holat-va-javobgarlikdan-voz-kechish) ga qarang.

---

### Mundarija

1. [Umumiy ma'lumot](#1-umumiy-malumot)
2. [Qamrov, holat va javobgarlikdan voz kechish](#2-qamrov-holat-va-javobgarlikdan-voz-kechish)
3. [Tizim tuzilishi](#3-tizim-tuzilishi)
4. [Atamalar](#4-atamalar)
5. [O'rnatish](#5-ornatish)
6. [Dastlabki sozlash](#6-dastlabki-sozlash)
7. [Qo'llab-quvvatlanadigan manbalar](#7-qollab-quvvatlanadigan-manbalar)
8. [Ekspluatatsiya](#8-ekspluatatsiya)
9. [Diagnostika](#9-diagnostika)
10. [Xavfsizlik mulohazalari](#10-xavfsizlik-mulohazalari)
11. [Sozlamalar ma'lumotnomasi](#11-sozlamalar-malumotnomasi)
12. [Dasturchilar uchun](#12-dasturchilar-uchun)
13. [Litsenziya](#13-litsenziya)

---

## 1. Umumiy ma'lumot

Konnektor tashkilotda allaqachon ishlab turgan xavfsizlik vositalarini o'qiydi,
ularning yozuvlarini milliy sxemalarda belgilangan finding formatlariga o'giradi
va platformaning qabul qilish API'siga topshiradi. Qaysi vositalar ekani har bir
tashkilotning o'z masalasi: bir qanchasi tayyor holda qo'llab-quvvatlanadi,
qolganlarini esa ushbu kodni o'zgartirmasdan qo'shish mumkin —
[7-bo'lim, Qo'llab-quvvatlanadigan manbalar](#7-qollab-quvvatlanadigan-manbalar) ga qarang.

Aloqa **faqat tashqariga** yo'naltirilgan. Platforma tashkilot tarmog'iga o'zi
ulanmaydi va hech qanday skanerlash o'tkazmaydi; u tashkilot haqida biladigan
barcha ma'lumot — o'sha tashkilotning shu kabi konnektor orqali yuborgani.
Konnektor faqat bitta boshqaruv interfeysini taqdim etadi va u loopback manziliga
bog'langan.

**Platforma.** Findinglar **https://nsoc.csec.uz** manzilidagi milliy
kiberxavfsizlik platformasiga yetkaziladi. Uning qabul qilish API'si — manzillar,
envelope tuzilishi, HMAC imzolash sxemasi va tashkilotga beriladigan kalitlar —
**https://nsoc.csec.uz/docs/** sahifasida bayon etilgan, telemetriya shartnomasi
(UzCORE 1.0: uchta so'rov formati va ularning rasmiy JSON Schema fayllari) esa
**https://rakhmatillo.github.io/uzcore-docs/** sahifasida e'lon qilingan. O'sha qo'llanma interfeysning asosiy ta'rifi hisoblanadi; ushbu
konnektor esa uning bir amalga oshirilishi.

Loyiha ikki mas'uliyatni ajratadi:

- **core** — tekshirish, navbatga qo'yish, autentifikatsiya, qayta urinish va
  yetkazib berishni bajaradi va har bir o'rnatishda bir xil;
- **adapterlar** — tashkilotga xos yagona qism; ularning yagona vazifasi manba
  vositani o'qib, finding tanasini to'ldirish.

## 2. Qamrov, holat va javobgarlikdan voz kechish

### 2.1 Maqsadi

Ushbu loyiha — **namunaviy amalga oshirish (reference implementation)**. Uning
asosiy maqsadi — o'rgatish va namoyish qilish: tashkilot UzCORE ga qanday
ulanishi va unga ma'lumot yetkazishini ishlaydigan kod orqali ko'rsatish —
envelope tuzilishi, sxema shartnomasi, HMAC autentifikatsiya sxemasi va tarmoq
hamda platformadagi uzilishlarga chidamli yetkazib berish modeli.

Tashkilotlar uni to'g'ridan-to'g'ri joriy qilishi, o'ziga moslashtirishi yoki
o'z integratsiyasini yozishda namunaviy spetsifikatsiya sifatida ishlatishi
mumkin. Uchala usul ham ko'zda tutilgan.

### 2.2 Javobgarlikdan voz kechish

**Dastur "qanday bo'lsa shundayligicha" (as is), oshkora yoki nazarda tutilgan
hech qanday kafolatsiz taqdim etiladi.** Xususan, yuqoridagilarni cheklamagan holda:

- **Yetkazib berish kafolatlanmaydi.** Konnektor turg'un navbatdan "kamida bir
  marta" yetkazishni amalga oshiradi, biroq har qanday findingning platformaga
  yetib borishini yoki muayyan vaqt ichida yetib borishini kafolatlay olmaydi.
  Natijaga tarmoq holati, platformaning ishlashi, kalitlarning amal qilishi,
  manba vositaning xatti-harakati va mahalliy sozlamalar ta'sir ko'rsatadi.
- **Yuborilgan ma'lumot uchun tashkilot javobgar.** Yuborilayotgan ma'lumotning
  to'g'riligi, to'liqligi, o'z vaqtidaligi va qonuniyligi konnektorni
  ishlatayotgan tashkilot zimmasida. Dastur uzatilayotgan mazmunni sxema tekshiruvidan boshqa hech qanday
  jihatdan tekshirmaydi.
- **O'z o'rnatishi uchun tashkilot javobgar.** Bunga server xavfsizligi, kalitlarni himoyalash, xizmat ishlab turganini
  kuzatib borish va ma'lumot haqiqatan yetkazilayotganiga ishonch hosil qilish
  kiradi.
- **Hech qanday javobgarlik qabul qilinmaydi** — mualliflar, hissa qo'shuvchilar
  va UzCORE ushbu dasturdan foydalanish natijasida yuzaga keladigan har qanday
  zarar uchun, jumladan yetkazilmagan, kechikkan, takroran yoki noto'g'ri
  yetkazilgan findinglar uchun va bunday holatning har qanday tartibga soluvchi
  yoki shartnomaviy oqibati uchun javobgar emas.
- **Bu UzCORE ning rasmiy xizmati emas** va undan foydalanish tashkilotning
  hisobot berish majburiyatini o'z-o'zidan bajarmaydi. Tashkilotlar o'z
  majburiyatlari bajarilganini mustaqil ravishda tasdiqlashlari lozim.

Yuridik kuchga ega shartlar — dastur tarqatilayotgan Apache License 2.0
shartlari, xususan **7-bo'lim (Kafolatdan voz kechish)** va **8-bo'lim
(Javobgarlikni cheklash)**. Ushbu bo'lim mualliflarning niyatini oddiy tilda
bayon qiladi va o'sha shartlarni o'zgartirmaydi.

### 2.3 Holati

Ushbu hujjatda tavsiflangan interfeyslar amalda qo'llanilmoqda, biroq loyihaga qo'llab-quvvatlanadigan mahsulot emas, balki namuna sifatida
qarash lozim.
`connector/schemas/` katalogiga o'zgarishsiz (bayt-bayt) ko'chirilgan rasmiy
UzCORE 1.2.0 sxemalari platforma bilan shartnomani tashkil etadi; sxema versiyasi doirasida ularga kiritiladigan o'zgarishlar
qo'shimcha va orqaga moslashuvchan bo'ladi.

## 3. Tizim tuzilishi

Yig'ish belgilangan oraliqda, sukut bo'yicha har 60 soniyada amalga oshiriladi.
Har bir finding to'rt bosqichni bosib o'tadi:

```
   manba vositalar           konnektor                        platforma
  ┌──────────┐   ┌──────────────────────────────────┐    ┌────────────────┐
  │  SIEM    │   │ ①adapter → ②tekshirish → ③outbox │ ④  │ /api/connector │
  │  SOAR    │──▶│  o'qish    sxemalarga    turg'un │───▶│  bulk-alerts   │
  │  EDR ... │   │  va o'girish  qarshi     navbat  │    │  bulk-incidents│
  └──────────┘   └──────────────────────────────────┘    └────────────────┘
```

**① Adaptatsiya.** Adapter — muayyan manba vositani biladigan yagona komponent. U yozuvlarni o'qib, finding tanasini to'ldiradi. Undan keyingi barcha
bosqichlar hamma manbalar uchun umumiy; aynan shu sababli yangi manba qo'shish yetkazib berishga ta'sir qilmaydi.

**② Chekkada tekshirish.** Har bir finding navbatga qo'yilishdan **oldin** milliy
JSON sxemalarga (Draft 2020-12) qarshi tekshiriladi. Shu sababli xato mapping platforma tomonidan keyinroq emas, balki shu yerda,
darhol va aynan qaysi maydon ekanini ko'rsatgan xabar bilan rad etiladi.

**③ Turg'un navbat.** Findinglar har qanday tarmoq amaliyotidan oldin mahalliy
SQLite navbatiga yoziladi. Natijada platformadagi uzilish, tarmoq nosozligi yoki serverning qayta ishga
tushishi ma'lumot yo'qolishiga emas, faqat yetkazishning kechikishiga olib
keladi. Yetkazib berish eksponensial backoff bilan qayta
urinadi, circuit breaker esa javob bermayotgan manzilga urinishlarni to'xtatadi.

**④ Topshirish.** So'rovlar tashkilotning HMAC kaliti bilan imzolanadi. Har bir
finding manba yozuvidan deterministik tarzda olingan **idempotency key** bilan
boradi; platforma shu kalit orqali takroriy topshirishni taniydi. "Kamida bir
marta" yetkazish va server tomonidagi takrorni aniqlash birgalikda "amalda bir
marta" semantikasini beradi — aynan shu narsa jarayonning istalgan nuqtasida uzilishni xavfsiz qiladi.

Tashkilot so'rovni imzolagan kalit orqali aniqlanadi, xabar ichidagi biror maydon
orqali emas.

## 4. Atamalar

Quyidagi atamalar boshqaruv interfeysida va xizmat loglarida uchraydi, shuning
uchun ularni bilib qo'yish foydali.

| Atama | Ta'rifi |
|---|---|
| **finding** | Yuboriladigan bir birlik ma'lumot; har doim quyidagi uch turdan biri. |
| **`alert`** | Manba vosita ishlab chiqargan bitta detection, OCSF 1.9.0 Detection Finding ko'rinishida. |
| **`incident_report`** | Ko'rib chiqilgan case va uning hayotiy sikli; keyingi mazmunli o'zgarishlar ham yuboriladi. |
| **`asset_inventory`** | Tashkilot infratuzilmasining ma'lum paytdagi ro'yxati: qurilmalar, dasturlar va ma'lum zaifliklar. |
| **connector** | Bitta sozlangan manba va u qaysi tashkilot nomidan hisobot berishi. Bitta vosita bir necha marta, har bir tashkilot uchun alohida sozlanishi mumkin. |
| **telemetry** | Manbadan olinadigan ma'lumot toifasi; har biri boshqalaridan mustaqil yoqiladi. |
| **outbox** | Yetkazilishini kutayotgan findinglarning turg'un mahalliy navbati. |
| **idempotency key** | Manba yozuvining deterministik barmoq izi; takroriy topshirish shu orqali aniqlanadi. |
| **watermark** | Manba qayergacha o'qilgani; yig'ish boshidan emas, o'sha joydan davom etadi. |

## 5. O'rnatish

**Talablar.** Debian yoki Ubuntu server va Python 3.11 yoki undan yuqori versiya.

```bash
sudo apt-get install -y make python3-venv
git clone <repozitoriy> && cd national-cyber-connector

make deb
sudo apt-get install -y ./dist/national-cyber-connector_*.deb
```

Paket systemd unit'ini, alohida imtiyozsiz xizmat foydalanuvchisini va mustaqil
Python muhitini o'rnatadi; o'rnatish vaqtida tarmoq talab etilmaydi. Xizmat
yoqiladi va ishga tushiriladi, boshqaruv tokeni esa yaratiladi:

```bash
systemctl status national-cyber-connector
sudo grep CONNECTOR_UI_TOKEN /etc/national-cyber-connector/connector.env
```

> Paket ichida Python muhiti joylashgani sababli u yig'ilgan mashinaning Python
> versiyasi va protsessor arxitekturasiga bog'liq. Bu o'rnatish vaqtida
> tekshiriladi va mos kelmasa, ishlamaydigan xizmat qoldirish o'rniga aniq xabar
> bilan to'xtaydi. Paketni qaysi operatsion tizimga o'rnatsangiz, o'shanda yig'ing.

<details>
<summary>Xizmat o'rnatmasdan sinab ko'rish</summary>

```bash
pip install -e .
export CONNECTOR_UI_TOKEN=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')
connector serve
```

Ma'lumotlar bazalari joriy katalogda yaratiladi.
</details>

## 6. Dastlabki sozlash

Sozlash to'liq **http://127.0.0.1:8770/** manzilidagi boshqaruv interfeysida
bajariladi. Tokenni kiriting va **Load** ni tanlang.

> Interfeys ataylab loopback manziliga bog'langan
> ([10-bo'lim](#10-xavfsizlik-mulohazalari) ga qarang). Uzoqdagi server uchun
> portni ochmang, balki uzating: `ssh -L 8770:127.0.0.1:8770 <server>`
>
> Manzil va port `/etc/national-cyber-connector/connector.env` faylidagi
> `CONNECTOR_UI_HOST` va `CONNECTOR_UI_PORT` orqali belgilanadi; standart qiymat
> — `127.0.0.1:8770`. Bu sozlamaning **interfeysda yo'q** yagona qismi, chunki
> interfeysning o'zi shu soket orqali ochiladi; qarang:
> [deploy/README.md](deploy/README.md#changing-the-interface-or-port).

**6.1 Platforma kalitlari — General.** Platforma bergan uchta qiymatni kiriting:
**Platform URL** (`https://nsoc.csec.uz`), **Organization ID** va **HMAC key**.
Tashkilot identifikatori va kalit sizga beriladi; ularni qanday olish hamda
qabul qilish API'sining to'liq ta'rifi uchun
[https://nsoc.csec.uz/docs/](https://nsoc.csec.uz/docs/) ga qarang. **Save settings** ni
tanlang. Bu bajarilmaguncha xizmat logda `waiting to be configured` deb yozadi va hech
narsa yig'maydi; bu kutilgan dastlabki holat, xato emas.

**6.2 Manba qo'shish — Connectors.** **+ Add connector** ni tanlang, vositani
tanlang va xohlasangiz tavsifiy nom bering. Identifikator avtomatik ajratiladi
(`wazuh`, `wazuh-2` va hokazo); u `connector status` da va xizmat loglarida ko'rinadi hamda konnektor mavjud
bo'lgan davr mobaynida o'zgarmaydi.

**6.3 Manbani sozlash.** **Connection** maydonlarini to'ldiring. **Delivers to**
bo'limi bo'sh qoldiriladi, agar konnektor **General** da sozlangan tashkilotdan
boshqasi nomidan hisobot bermasa; bitta o'rnatish bir necha tashkilotga shu
mexanizm orqali xizmat qiladi. **Collect from this tool** ostida kerakli
telemetriyalarni tanlang va **Save** ni bosing.

**6.4 Tekshirish.** **Test connection** ni tanlang — u formaga hozir kiritilgan
qiymatlarni baholaydi. Muvaffaqiyatli natija
`OK — reachable; case list readable` ko'rinishida qaytadi. Konnektorni yoqing va
**Save** ni bosing; holat ko'rsatkichi **enabled · verified** bo'lishi kerak.

**6.5 Tasdiqlash.** Yetkazilgan findinglar soni taxminan bir yig'ish oralig'i
ichida **Overview** sahifasida paydo bo'ladi; buni buyruq satridan ham ko'rish
mumkin:

```
$ connector status
Delivery
                         delivered  waiting  attention   today   last delivered
  Incidents                     34        0          0       2   4 minutes ago
  Alerts                     5,019        0          0      37   just now
```

`waiting` ustuni nolga intilishi kerak. `attention` ustunidagi noldan farqli
qiymatlar platforma rad etgan findinglarni bildiradi;
[9-bo'lim](#9-diagnostika) ga qarang.

Sozlamalardagi o'zgarishlar keyingi yig'ish siklida kuchga kiradi. Qayta ishga
tushirish talab etilmaydi.

## 7. Qo'llab-quvvatlanadigan manbalar

Vositani ulashning uchta yo'li bor. Uchalasi ham bir xil findinglar ishlab
chiqaradi va bir xil tekshiruv hamda yetkazib berish yo'lidan o'tadi; farqi
faqat mappingni kim beradi.

| | Tayyor (built-in) | Deklarativ spec | Python plugin |
|---|---|---|---|
| Bu nima | konnektor bilan birga keladi | JSON hujjat | serverdagi `.py` fayl |
| Kim qo'shadi | shu yerda qo'llab-quvvatlanadi | istalgan kishi, boshqaruv interfeysida | tizim administratori |
| Kod o'zgaradimi | yo'q | yo'q | yo'q |

### 7.1 Tayyor qo'llab-quvvatlanadiganlar

| Manba | Telemetriya | Finding turi | Yig'ish |
|---|---|---|---|
| Wazuh Indexer | Detections | `alert` | inkremental, 60 s |
| Wazuh Indexer | Asset inventory | `asset_inventory` | kunlik surat |
| Updive SOAR | Incident reports | `incident_report` | to'liq qayta o'qish, 60 s |
| Updive SOAR | Detections | `alert` | inkremental, tarixni ham o'qiydi |
| Updive SIEM | Detections | `alert` | inkremental, tarixni ham o'qiydi |
| Updive SIEM | Asset inventory | `asset_inventory` | kunlik surat |
| SOCFortress CoPilot | Incident reports | `incident_report` | to'liq qayta o'qish, 60 s |
| SOCFortress CoPilot | Detections | `alert` | inkremental, 60 s |
| SOCFortress CoPilot | Asset inventory | `asset_inventory` | kunlik surat |
| TheHive | Incident reports | `incident_report` | to'liq qayta o'qish, 60 s |
| TheHive | Detections | `alert` | inkremental, 60 s |
| FortiSIEM | Incident reports (case'lar) | `incident_report` | to'liq qayta o'qish, 60 s |
| FortiSIEM | Detections (incident'lar) | `alert` | inkremental, 60 s |
| FortiSIEM | Asset inventory (CMDB) | `asset_inventory` | kunlik surat |
| FortiSOAR | Incident reports | `incident_report` | to'liq qayta o'qish, 60 s |
| FortiSOAR | Detections | `alert` | inkremental, 60 s |

**Sinovdan o'tgan versiyalar.** Har bir adapter quyidagi versiyaga qarab
yozilgan va tekshirilgan. Boshqa versiyalar sinovdan o'tmagan. API'si
o'zgargan manba **Test connection**'ga baribir javob berishi mumkin, shuning
uchun manba yangilangandan keyin `connector status`ni tekshiring.

| Manba | Sinovdan o'tgan versiya | Qayerda |
|---|---|---|
| Wazuh Indexer | Wazuh 4.8 yoki undan yangi (state indekslarini o'qiydi) | ishlayotgan tizim |
| Updive SOAR | `/cases/detailed` v2 (2026-yil sentyabr) | ishlayotgan tizim |
| Updive SIEM | qayd etilmagan | ishlayotgan tizim |
| SOCFortress CoPilot | qayd etilmagan | ishlayotgan tizim |
| TheHive | 5.7.6-1 (API v1; v0 ishlatilmaydi) | laboratoriya |
| FortiSIEM | 7.6 (agent 7.6.1) | laboratoriya |
| FortiSOAR | 7.6.1-5275 (API `/api/3`) | laboratoriya |

FortiSIEM case'lari hali haqiqiy yozuv bilan tekshirilmagan: laboratoriyada
birorta ham case bo'lmagan.

Yuqoridagi yig'ish usullaridan ikkitasi izoh talab qiladi.

**Case'lar har siklda to'liq qayta o'qiladi.** Case — o'zgaruvchan yozuv: umri
davomida boshqa xodimga o'tkaziladi, darajasi ko'tariladi va yopiladi. Yig'ishni
faqat oldingi sikldan keyin o'zgargan yozuvlar bilan cheklash aynan incident
hayotiy sikli yetkazishi lozim bo'lgan o'tishlarni tashlab ketardi. Shu sababli
barcha yozuvlar o'qiladi, idempotency key esa mazmunan o'zgarmaganlarini
chetlab o'tadi.

**Updive SIEM uchun URL — uning API manzili, veb-interfeysi emas.** Bular
alohida portlardagi alohida xizmatlar, va veb-interfeys har qanday so'rovga o'z
sahifasi bilan javob beradi — shuning uchun unga yo'naltirilgan konnektor HTML
o'qiydi va hech narsa yubormaydi. Konnektor buni aniqlaydi va tushunarsiz xato
o'rniga shu haqda aytadi.

**Asset inventory kuniga bir marta yig'iladi va har kalendar kunning faqat
birinchi surati topshiriladi.** Surat — infratuzilmaning to'liq ro'yxati; uni
tez-tez yig'ish tashkilot infratuzilmasiga yuk beradi, lekin ma'lumotni
yangiroq qilmaydi.

**Bir ishlab chiqaruvchining SIEM va SOAR'i bitta detection'ni bir marta
yuboradi.** SOAR SIEM ko'targan har bir alert'ni qabul qiladi. Ikkala
konnektorda detection'lar yoqilgan bo'lsa, ikkalasi ham yuboradi, lekin
SIEM'dan kelgan SOAR alert'i **SIEM'ning alert id'si** ostida, SIEM mazmuni va
SOAR'dagi triage holati bilan yuboriladi. Shuning uchun platformada ikkita emas,
bitta alert saqlanadi, incident'dagi alert'lar ro'yxati ham shu id'larni
ko'rsatadi. Bu Updive SIEM bilan Updive SOAR'ga, hamda FortiSIEM bilan
FortiSOAR'ga tegishli.

**Ulanishda ko'p xato qilinadigan joylar:**

- **FortiSIEM** — foydalanuvchi `<tashkilot>/<foydalanuvchi>` ko'rinishida
  yoziladi (masalan, `super/admin`), chunki service-provider o'rnatmasida
  tashkilot qismi credential'ni bitta mijoz bilan cheklaydi.
- **FortiSOAR** — URL serverning ildiz manzili (`https://<host>`, `/api/3`
  siz), credential esa FortiSOAR'da yaratilgan **API key**, foydalanuvchi
  paroli emas.

### 7.2 O'z manbangizni qo'shish

Adapteri shu yerda mavjud bo'lmagan vosita **kodni o'zgartirmasdan** ulanadi:

- **Deklarativ spec** — **Custom adapters** sahifasiga joylashtiriladigan JSON
  mapping. Uni istalgan kishidan qabul qilish xavfsiz, chunki spec hech qachon
  kodga aylanmaydi: u faqat siz sozlagan manbani o'qiy oladi va finding
  maydonlarini to'ldiradi, boshqa hech narsa qila olmaydi.
- **Python plugin** — tizim administratori sozlangan plugin katalogiga
  o'rnatadigan fayl. U adapter qila oladigan hamma narsani ifodalay oladi va
  konnektorning to'liq huquqlari bilan ishlaydi — shuning uchun u hech qachon
  brauzerga joylashtirilmaydi.

Har ikki holatda ham adapter tayyor adapterlar o'tadigan bir xil muvofiqlik
tekshiruvlaridan o'tkaziladi.
[docs/adding-a-source.md](docs/adding-a-source.md) ga qarang (inglizcha).

## 8. Ekspluatatsiya

```bash
systemctl status national-cyber-connector
journalctl -u national-cyber-connector -f
connector status
```

| Manzil | Mazmuni |
|---|---|
| `/etc/national-cyber-connector/connector.env` | Boshqaruv tokeni va bazalar manzili (`0600` rejimi) |
| `/var/lib/national-cyber-connector/` | Navbat va sozlamalar bazalari |
| `/opt/national-cyber-connector/venv/` | Paket ichidagi Python muhiti |

**Detection'lari allaqachon mavjud manbani qo'shish.** Yangi konnektor
detection'larni birinchi ishga tushgan paytidan boshlab yig'adi; undan oldingilari
hech qachon o'qilmaydi. Ularni ham yuborish uchun konnektorni qo'shing, so'ng
xizmatni to'xtatib, bitta backfill siklini ishga tushiring (navbatdan bir vaqtda
faqat bitta jarayon yetkazishi mumkin):

```bash
sudo systemctl stop national-cyber-connector
connector run --instance <id> --since 2026-10-01T00:00:00Z
sudo systemctl start national-cyber-connector
```

`<id>` — konnektor identifikatori, `connector status` uni ko'rsatadi. `--since`
xizmat sikli allaqachon yozib qo'ygan boshlang'ich nuqtadan ustun turadi, so'ng
xizmat backfill o'qigan oxirgi detection'dan davom etadi. Incident report va
asset inventory uchun backfill kerak emas: ular har siklda to'liq o'qiladi.

**Yangilash** boshqaruv tokenini, sozlangan manbalarni va navbat mazmunini
saqlab qoladi:

```bash
make deb && sudo apt-get install -y ./dist/national-cyber-connector_*.deb
```

Joriy qilish tartibi, jumladan o'chirish,
[deploy/README.md](deploy/README.md) da bayon etilgan (inglizcha).

## 9. Diagnostika

**Xizmat ishga tushmayapti.** `/etc/national-cyber-connector/connector.env`
faylida `CONNECTOR_UI_TOKEN` yo'q. Boshqaruv interfeysi saqlangan kalitlarni
qaytargani sababli xizmat tokensiz ishga tushishdan bosh tortadi.

**Logda `waiting to be configured` yozuvi.** Platforma kalitlari kiritilgunga
qadar kutilgan holat (6.1-band). Xizmat ishlab turadi va kalitlar saqlangach
yig'ishni boshlaydi.

**Test connection maydonlar yetishmasligini bildiradi.** Funksiya saqlangan emas,
formada hozir turgan qiymatlarni baholaydi, shuning uchun majburiy maydonlar
avval to'ldirilishi kerak. Saqlanmagan qiymatlar asosida olingan natija
saqlangan tekshiruv holatini o'zgartirmaydi.

**Platforma HTTP 401 qaytarmoqda.** Ikki sabab shu tartibda ko'rib chiqilishi
lozim. Avval server soatini tekshiring (`timedatectl`): so'rovlar vaqt belgisi
bilan boradi va u ruxsat etilgan oraliqdan chiqsa rad etiladi. So'ngra
**Organization ID** va **HMAC key** ni platforma bergan qiymatlar bilan
solishtiring. Javob matni qaysi tekshiruv o'tmaganini ko'rsatadi.

**Manbaga ulanib bo'lmayapti.** Har bir manba yig'ish sikli ichida ajratilgan;
ulanib bo'lmaydigan bitta manba nomi bilan logga yoziladi va qolganlaridan
yig'ishga to'sqinlik qilmaydi.

**Hech qanday finding yetkazilmayapti.** Uchta shart bir vaqtda bajarilishi
kerak: konnektor yoqilgan, kamida bitta telemetriya tanlangan va platforma
kalitlari saqlangan. `connector status` har bir manbaning o'qilgan holatini
ko'rsatadi va yig'ish umuman ketayotganini bildiradi.

**Findinglar `attention` ostida to'planmoqda.** Ular platforma tomonidan butunlay
rad etilgan, odatda noto'g'ri tuzilgan tana yoki autentifikatsiya xatosi
sababli. Ularning mazmuni saqlanadi; sabab bartaraf etilgach, **Overview**
sahifasidagi **Retry all** ularni navbatga qaytaradi.

## 10. Xavfsizlik mulohazalari

- **Boshqaruv interfeysi `127.0.0.1` ga bog'langan va token talab qiladi.** U
  saqlangan kalitlarni qaytaradi va marshrutlanadigan manzilda ochilmasligi
  lozim; uzoqdan boshqarish uchun port uzatishdan foydalaning.
  `CONNECTOR_UI_HOST` uni ko'chirishi mumkin va bu operatorning ataylab qabul
  qilgan qarori hisoblanadi: loopback bo'lmagan har bir bog'lanish har bir
  ishga tushishda ogohlantirish sifatida jurnalga yoziladi, o'zgaruvchi esa
  interfeysning ichida emas, `root` ga tegishli `0600` faylda turadi. TLS
  teskari proksi ortida bu maqbul sozlama; marshrutlanadigan manzilda to'g'ridan
  to'g'ri ochilgan holda esa — yo'q.
- **Manba kalitlari `connector-config.db` da shifrlanmagan holda saqlanadi.** Bu
  ataylab qabul qilingan qaror bo'lib, uning asosi saqlash usuli emas, kirish
  yo'lidir: baza fayli `0600` rejimida yaratiladi, interfeys faqat loopback
  manzilidan ulanishlarni qabul qiladi va har bir so'rov boshqaruv tokenini
  talab qiladi. Uchala nazorat ham bir xil darajada muhim.
- **Xizmat alohida imtiyozsiz foydalanuvchi ostida ishlaydi** —
  `NoNewPrivileges`, `ProtectSystem=strict` va `ProtectHome` bilan — va faqat
  bitta katalogga yozish huquqiga ega.
- **Hech bir findingda tashkilot identifikatori bo'lmaydi.** Platforma hisobot
  beruvchi tashkilotni so'rovni imzolagan kalit orqali aniqlaydi. Bu qabul qilish
  modelining ajratish kafolati va HMAC kalitini shunga mos darajadagi maxfiy
  ma'lumot sifatida saqlash zarurligining sababi.

## 11. Sozlamalar ma'lumotnomasi

Sozlamalar **General** sahifasida boshqariladi.

| Sozlama | Sukut bo'yicha | Ta'siri |
|---|---|---|
| Poll interval (seconds) | `60` | Detection va case'lar uchun yig'ish oralig'i |
| Asset snapshot interval (seconds) | `86400` | Asset inventory uchun yig'ish oralig'i |
| Retention (days) | `30` | Yetkazilgan ma'lumot saqlanadigan muddat |
| Max delivered rows kept | `1000` | Har konnektor va finding turi uchun; navbat bazasi hajmini cheklaydi |
| Retention sweep interval (seconds) | `86400` | Tozalash o'tkazish chastotasi |

Ikkala oraliqni ham har bir konnektor uchun uning **Delivers to** bo'limida
qayta belgilash mumkin.

## 12. Dasturchilar uchun

```bash
make install-dev
make test          # tarmoqqa chiqmaydi; haqiqiy manbalarga tegmaydi
make run           # alohida bazadan foydalanadigan ajratilgan nusxa
```

- [https://nsoc.csec.uz/docs/](https://nsoc.csec.uz/docs/) — platformaning o'z
  Connector API Guide qo'llanmasi: manzillar, envelope, imzolash va tashkilotga
  beriladigan kalitlar. Ushbu konnektor amalga oshiradigan interfeysning asosiy
  ta'rifi.
- [docs/architecture.md](docs/architecture.md) — kod tuzilishi va uni boshqaruvchi
  cheklovlar (inglizcha)
- [docs/adding-a-source.md](docs/adding-a-source.md) — qo'shimcha manbani
  integratsiya qilish (inglizcha)
- [CONTRIBUTING.md](CONTRIBUTING.md) — kelishuvlar va invariantlar (inglizcha)

## 13. Litsenziya

Apache License, Version 2.0 asosida litsenziyalangan. [LICENSE](LICENSE) ga
qarang.

Ushbu dasturdan foydalanish o'sha litsenziya shartlariga, jumladan kafolatdan
voz kechish (7-bo'lim) va javobgarlikni cheklash (8-bo'lim) qoidalariga
bo'ysunadi. Shuningdek
[2-bo'lim](#2-qamrov-holat-va-javobgarlikdan-voz-kechish) ga qarang.
