# Tjipp för iPhone

SwiftUI-app med Mitt ID, Legitimera, Aktivitet och Inställningar.
Appen använder [verifieringsservern](../verification/README.md).

## Utgåvor

Telefonpiloten avslutades den 10 november 2026 enligt [projektets webbplats](https://folkidentitet.se).
Ingen appinstallation startar om testtjänsterna.

- **Tidigare TestFlight-pilot: 0.2.0 (112)**, byggd från `ac4160fe6ce819b360c5a8532c32b2eceb40a84b`.
  Innehåller automatisk testaktivering, fortsatt registrering efter statusfel,
  spärr före nyckelborttagning och systemstyrt ljust/mörkt utseende.
  Inskickad till Apples betagranskning den 29 oktober 2026. Då var status
  *Waiting for Review* och den publika inbjudningslänken avstängd. Kontrollera
  aktuell status i App Store Connect före nya inbjudningar. Piloten avser Sverige.
- **Utvecklingsbygge: 0.2.0 (116)**. Har [Tjipps formspråk](DESIGN.md),
  åtta färgval, fyra mönster, runt passfoto och tangentbordsanpassade huvudknappar.
  Underskrift med säkerhetskod visar hela texten och båda beslutsvalen.
  Kameraramarnas geometri bevaras. Bygget är avsett för lokal provning.
- **Registreringsändring i källkoden sedan bygge 114**. Innehåller kameraguiden,
  lokal passbildskontroll samt versionsbunden information, separata val och
  kvittohantering före registrering. Kräver serverns nya `/native/notice`
  och `/native/consent` samt konfigurerad informationsfil; se
  [registreringsflödet](../docs/registreringsinformation.md).
  Den nya informationen kräver en kompatibel privat testserver; den avslutade
  telefonpiloten är inte en sådan verifierad serverkombination.
- **Tidigare lokalt bygge: 0.2.0 (113)** från
  `8b6a83ce0cd3b3b3ae7e11232a96d5f9ec88327f` installerades den 30 oktober.
  Den installationen omfattar inte de nya registreringskvittona.

Källkod, installerad app och TestFlight-utgåva kan alltså skilja sig.
Läs version och byggnummer i appens Inställningar och knyt prov till exakt
serverrevision. En merge publicerar varken en app eller en serveruppdatering.

## Öppna i Xcode

Från repots rot:

```sh
open ios/PassportCapture.xcodeproj
```

1. Använd schemat **PassportCapture** och en ansluten
   iPhone med iOS 16 eller senare. Swift Package Manager hämtar de låsta
   beroendena. CI använder Xcode 16.4; de signerade byggena 112 och 113 byggdes med Xcode 27.1.
2. Välj Apple-utvecklingsteam och bundle-ID under **Signing & Capabilities**.
   Aktivera **NFC Tag Reading** och **App Attest** i App ID/provisioneringsprofilen.
   Standard-ID är `se.openid.PassportCapture`. Samma team och bundle-ID ska
   anges på servern.
3. För en egen privat server: starta [pilotmiljön](../deployment/README.md) på en Linux-dator.
   Telefonen måste nå HTTPS-adressen och lita på certifikatet. För en privat
   test-CA behöver dess rot installeras och betros på telefonen.
4. Kör appen och välj **Öppna Tjipp**. Nya installationer ansluts automatiskt
   till `https://api.openid.tensetti.io`, utan VPN eller kopplingskod.
   Sparad serverkonfiguration behålls för befintliga privata test-ID:n.
5. Välj **Registrera med ditt pass**. Välj **Skanna passuppgifter** och rikta kameran mot kodraderna på fotosidan.
   Kontrollera de ifyllda uppgifterna. Manuell inmatning (datum ÅÅMMDD) finns kvar.
   Godkänn överföringen och läs chipet. Håll sedan
   telefonen mot passet igen när säkerhetskontrollen startar. Därefter tas
   tre kamerabilder: framåt och åt båda sidor. Följ ovalen och håll kvar tills
   respektive bild har tagits. NFC-kontrollen kräver kontakt med servern hela tiden.
6. Uppdatera **Mitt ID**. I det valda [TestFlight-testläget](../docs/testflight-beta.md)
   aktiveras test-ID:t automatiskt efter godkända kontroller, utan e-post.
   I standardläget väntar registreringen på ett separat
   [aktiveringsbeslut](../verification/README.md#aktivera-och-prova-inloggning).
   Prova sedan
   [QR-inloggningen](../verification/README.md#saml-inloggning-med-passets-identitet).

Debug använder App Attest `development` och en privat testserver med
`--development-attestation`. Release använder `production` så att ett
signerat bygge för registrerade telefoner kan använda den publika betan.
Miljön styrs av `APP_ATTEST_ENVIRONMENT` i projektgeneratorn. Installation
från Xcode kräver Apple-signering men ingen App Store-publicering.
TestFlight använder alltid produktionsmiljön. Betaservern tillåter automatisk
anslutning endast med produktionsattestering. Kontrollera den exporterade
appens entitlement och provisioneringsprofil före installation; byggläge
ensamt är inget attestbevis. Se [Apples miljöbeskrivning](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.devicecheck.appattest-environment).

## Funktioner

Formspråk, logotypkällor, färg/mönster och tangentbordsbeteende beskrivs i
[gränssnittsinstruktionen](DESIGN.md).

Appen följer iPhones inställning för ljust eller mörkt utseende, även när
systemet byter automatiskt. Bakgrunder, text, formulärpaneler, kontrollkod,
knappar och felmeddelanden har färger för båda lägena. ID-kortet följer utseendet med en svag personlig färgton;
kamerans överlägg och integritetsskyddet behåller mörk bakgrund med ljus text. `PaletteTests`
kontrollerar färgbyte och minst 4,5:1 kontrast för de angivna textparen;
detta är inte en fullständig tillgänglighetsgranskning.

| Vy | Funktion |
|---|---|
| Mitt ID | Namn, passfoto, MRZ-födelsedatum och aktuell serverstatus. Status rensas vid låsning och nätverksfel. |
| Registrera | DG1/DG2/DG14/SOD, serverstyrd PACE och chipautentisering, tre AVFoundation-bilder och App Attest. Rådata sparas inte på telefonen; servern sparar en krypterad personprofil. |
| Legitimera | Tjänst, syfte, kontrollkod och giltighet visas före godkännande eller nekande. Ny lokal användarverifiering krävs. |
| QR och länkar | Endast `openid://request/<64 hextecken>`. Begäran hämtas från den konfigurerade servern. |
| Aktivitet | De 50 senaste serverhändelserna. |
| Inställningar | Anslutning, applås, permanent spärr och borttagning av en bekräftat spärrad nyckel. |

I den publika betan kan innehavaren spara en separat spärrkod under
Inställningar. Koden används av appen eller webbformuläret även när
verifieraren är stängd. Den måste ha hämtats före avbrottet och sparats utanför
telefonen för att fungera vid förlust. Privata ID:n migreras inte automatiskt.
Ny telefon kräver ny registrering och aktivering enligt det valda testläget.
Se [avisering och spärr](../docs/avisering-och-sparr.md).

### Avbruten registrering och ny nyckel

| Lokalt och verifierat tillstånd | Tillåten åtgärd |
|---|---|
| Ingen nyckel | Skapa en ny enhetsnyckel och starta passregistreringen. |
| Nyckel men ingen hämtad serverstatus, även efter nätverksfel | Fortsätt registreringen med samma nyckel. Ingen automatisk radering eller aktivering sker. Servern nekar återregistrering av en redan registrerad nyckel. |
| Väntande, aktivt eller utgånget ID | Behåll nyckeln och spärrkoden. Spärra först; utgång räcker inte för borttagning. |
| Spärrat ID, bekräftat för rätt nyckel av verifieraren eller den separata spärrtjänsten | Ta bort den lokala nyckeln och påbörja ny pass- och ansiktskontroll. |

Innehavaren initierar spärren efter lokal användarverifiering. Serverns
spärrbeslut kan inte skapas av borttagningsknappen. Den separata tjänstens
bekräftelse gäller under den aktuella upplåsningen även om verifieraren är
otillgänglig. Efter låsning hämtas status eller bekräftas spärren igen.
Om Keychain inte kan radera nyckeln behålls spärrkoden och appens tillstånd.
Ett misslyckat statusanrop får inte dölja fortsatt registrering.

`WalletRecoveryTests` provar återförsök med samma nyckel, förbud mot borttagning
före spärr, låsning, fel vid nyckelradering och ny nyckel efter bekräftad spärr.
XCUITest öppnar det riktiga passformuläret efter simulerat statusfel och provar
borttagningsflödet. Testerna använder syntetisk lagring och ersätter inte
fysiska prov av Secure Enclave, NFC, biometri och serverns aktivering.

## Fotografering

Vision vägleder placering, avstånd, huvudvinkel och bildkvalitet. Tre bilder
krävs i serverns ordning. Förhandsbilden är speglad; skickade bilder är ospeglade.
Segmenten runt ovalen visar geometrisk närhet till rätt position, även innan
huvudet når målvinkeln. Orange visar närhet; grönt visar godtagbar position
med tillräcklig bildkvalitet eller ett redan taget delsteg. Text och bockar
kompletterar färgerna. En instruktion visas under kameran och dämpas mot
kortvariga förändringar. Förhandsbilden begränsas på korta skärmar så att
instruktionen ryms. Serverns ordning bevaras även om första bilden är en sida.

Varje bild väljs som den bästa Vision-kvaliteten i ett kort fönster: minst
0,18 sekunders godtagbara observationer och minst tre prover. Kameran
analyserar högst cirka 17 gånger per sekund. Endast den bästa JPEG-kandidaten
behålls, aldrig en referens till kamerans återanvända pixelbuffert. Inga
mellanbilder skrivs till disk. Befintliga geometriska och kvalitetsgränser
behålls; naturlig rörelse tillåts inom dem. Korta kvalitetsdippar pausar högst
0,25 sekunder sammanlagt utan att ge framdrift. Ett kandidatfönster får vara
högst 0,50 sekunder gammalt. Stora hopp kasserar kandidaten. Bekräftelsen
visas i 0,30 sekunder med lätt haptik.

Mindre korrigeringar bevarar färdiga bilder. Flera ansikten eller mer än en
sekunds förlorad ansikts-/tidskontinuitet rensar samtliga bilder och börjar
om i samma serverordning. Kameraavbrott avbryter hela körningen. Detta är
lokala fångstregler, inte bevis på obruten identitet eller liveness.
Målet 5–10 sekunder från start till tre bilder behöver mätas på riktiga
telefoner. Simulatorprover styrker inte den tiden eller biometrisk kvalitet.

Registreringen visar riktningsoval, bildnummer och en aktuell instruktion.
**Inställningar → Prova ansiktskameran** visar även diagnostikindikatorer och
kastar bilderna efter det lokala provet. Inget serveranrop eller registrering sker.
Ordningen för de tre bilderna kommer från servern efter chipkontrollen
(`poses` i svaret, `CapturePose.sequence(server:)`). Servern kontrollerar App
Attest, bildunikhet, ansiktsjämförelse, PAD och att huvudet är vridet enligt
begärd ordning (landmärkesparallax), men inte ett sammanhängande rörelseförlopp.
Oberoende prov av film och injektion återstår.

### Säkerhetskod

En begäran med `verification: "pin"` visar ett kodfält; **Godkänn/Skriv under**
skickar koden tillsammans med enhetssignaturen, som fortfarande kräver Face ID
eller enhetskod. Koden väljs eller byts under **Inställningar → Säkerhetskod**
(byte kräver nuvarande kod). Fel kod håller begäran öppen och visar antal försök
kvar; spärrad kod kräver ny registrering. Servern avgör, appen avvisar bara
uppenbart svaga koder i förväg.

### Underskrift

En begäran med `signMessage` visas som **Begäran om underskrift** med hela
texten som ren text (`Text(verbatim:)`). Knappen **Skriv under** skickar
åtgärden `sign`; den vanliga godkännandeåtgärden avvisas för underskrifter,
även av servern, så en äldre app kan inte skriva under utan att visa texten.

## Nycklar och avbrott

En separat, ännu inte UI-ansluten nyckelkomponent för åldersbevis finns i
`AgeProofKeys.swift`. Den använder nya engångsnycklar och skiljer COSE-signaturer
från identitetsnyckelns DER-signaturer. Utgivningsbindning, tillstånd och
kvarstående provider-/hårdvaruprov beskrivs i
[åldersverifieringen](../docs/aldersverifiering.md#privat-utgivningsbindning-och-native-nycklar).
`AgeProofKeysTests` provar verkliga CryptoKit-programvarusignaturer, ändrad
samtyckesdata, samtidighet och förbrukning vid lagrings-/signeringsfel.

P-256-nyckeln skapas med `SecureEnclave.P256.Signing.PrivateKey`,
`privateKeyUsage` och `userPresence`. Enhetskod och Secure Enclave krävs.
Omsluten nyckelrepresentation, serveradress och kopplingskod lagras i
Keychain med `WhenPasscodeSetThisDeviceOnly`, utan synkronisering.

App Attest binder publik nyckel och registreringsunderlag till sessionen.
Servern får ingen separat hårdvaruattestering av Secure Enclave-nyckeln.
Face ID/Touch ID bekräftar nyckelanvändning; jämförelsen med passporträttet
sker på servern.

Första NFC-läsningen hämtar dokumentfiler med NFCPassportReader. Den andra
vidarebefordrar serverns APDU-kommandon med CoreNFC. Servern behåller PACE-/CA-
nycklarna och verifierar chipets svar. Klienten tillåter bara SELECT, READ
BINARY, MSE, GENERAL AUTHENTICATE och GET RESPONSE, högst 128 kommandon.
Stöd: PACE ECDH-GM/AES och CA version 1 ECDH/AES; andra profiler avvisas.

Appen döljs när scenen är inaktiv och låses i bakgrunden. Pågående uppgifter
och LAContext avbryts, och sena nätverkssvar ignoreras. En redan skickad
begäran kan ha nått servern; hämta status efter återkomst.

Låsning rensar även väntande länkar och kodfel. Inmatade säkerhetskoder rensas
när kodvyn lämnas eller appen låses. Ett fördröjt statusanrop efter kodspärr
får inte fortsätta in i en ny upplåsning. Registreringen kontrollerar avbrott
efter Apples nyckel-/attesteringsanrop innan nästa nätverks- eller NFC-steg.
En pågående NFC-läsning kan fortfarande behöva avslutas i systemrutan;
resultatet får inte skickas vidare efter avbrott.

`WalletHTTP` hanterar alla appens serveranrop, även separat spärr, med HTTPS,
exakt svarsadress, JSON och nekade omdirigeringar. Svar begränsas under
strömning till 256 KiB för verifieraren och 4 KiB för spärrtjänsten.
Överföringen avbryts även vid fel i svarshuvud eller storlek. Diskcache och
cookiehantering är avstängda. Negativa URL-laddningsprov använder testdubblar;
de ersätter inte TLS-prov mot vald miljö.

Inställningar visar den installerade appens version och byggnummer. Använd
detta tillsammans med källrevision, IPA-kontrollsumma och signerad profil vid
ett [fysiskt acceptansprov](../docs/fysisk-acceptans.md).

## Bygg och testa

```sh
python3 ios/scripts/project.py
xcodebuild -resolvePackageDependencies -project ios/PassportCapture.xcodeproj -scheme PassportCapture -onlyUsePackageVersionsFromResolvedFile
xcodebuild -project ios/PassportCapture.xcodeproj -scheme PassportCapture -configuration Release -destination 'generic/platform=iOS' -disableAutomaticPackageResolution CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build
xcodebuild -project ios/PassportCapture.xcodeproj -scheme PassportCapture -destination 'platform=iOS Simulator,name=iPhone 16 Pro' CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO test
```

Projektfilen är incheckad. CI kontrollerar att generatorn `project.py` och
beroendeupplösningen lämnar projekt och låsfil oförändrade.

XCTest provar bindningen mellan visad begäran och signerade bytes, inklusive
byte av motpart, syfte, kod, nyckel, session och ursprung. XCUITest provar
SwiftUI-vyerna. Workflow `iPhone app` sparar testresultat och en
simulatorskärmbild i artefakten `iphone-app-evidence`.
`ChipRelayTests` provar kommandogränser, ordningsnummer och avvisade
skrivkommandon. NFC-sessionernas övergång och tidsgräns måste provas på telefon.
`CaptureGuideTests` provar positioner, stabilitet, tidsluckor, flera ansikten,
saknade mätvärden, låg kvalitet och upprepad sidovinkel. Kameravyn provas i
XCUITest med en separat simulatorfixtur, endast kompilerad i Debug/simulator.
CI sparar även `openID-capture-guide.png`. Fixturen öppnar ingen kamera och
kan inte registrera en identitet.

Simulatorn kan inte testa pass-NFC, Secure Enclave eller Apple App Attest.
Tidigare privata telefonprov har bekräftat passläsning, visat DG1-nummer,
SAML/OIDC-inloggning och nekande. De ersätter inte ett sammanhängande
registreringsprov på aktuell app-/serverkombination.
Den nya separata spärrfunktionen behöver fortfarande ett sammanhängande telefonprov.

## Kvar att verifiera

Biometrisk/PAD-kalibrering, modellrättigheter, certifikatspärr, registerkontroll
och oberoende granskning återstår; se [verifierarens
begränsningar](../verification/README.md#begränsningar).
Appen utfärdar ingen godkänd e-legitimation. Myndighetsanslutning och pushnotiser
ingår inte. Underskriftsflödet ovan är en testfunktion utan kvalificerad
underskrift eller betrodda långtidsbevis. [Säkerhetsinformationen](../SECURITY.md) beskriver gemensamma begränsningar.

## Kamerainläsning och fel i registreringen

VisionKit läser kodraderna lokalt med DataScannerViewController. En ram visar
hela porträttsidan, med diskreta markeringar för porträttet och kodraderna.
När giltiga åtkomstuppgifter hittas tas en stillbild automatiskt. Vision
kontrollerar sidans synliga kanter och läser kodraderna igen efter
perspektivkorrigering. Endast samma entydiga uppgifter med läsbarhetskonfidens
minst 0,75 används. Bilden behandlas i minnet och kastas. Återkopplingen ger
råd om sidans kanter, stillahållning och reflexer. Läsbarhetskontrollen är
inte en separat mätning av porträttskärpa eller en kalibrerad reflexdetektor.
Manuell inmatning finns kvar om automatiken inte fungerar. Passnummer,
födelsedatum och utgångsdatum fylls i först när en entydig TD3-rad med
korrekta kontrollsiffror och kalenderdatum har hittats. Ingen OCR-bild sparas
eller skickas. Kontrollsiffrorna är formatkontroller; äktheten avgörs fortsatt
av serverns signatur-, hash- och chipkontroll. Utökade passnummer och andra
MRZ-format kräver separat stöd; manuell inmatning finns kvar.

NFC-rutan visar svenska instruktioner och procent för den aktuella datadelen,
inte för hela registreringen. Efter läsning visas ett kvitto på att uppgifterna
har lästs. Om kontrollen misslyckas visar vyn stoppsteget och **Börja om**;
formuläret öppnas inte automatiskt med en missvisande stegindikator.

`PassportMRZTests` använder endast genererade kodrader och provar giltig rad,
fel kontrollsiffra, ogiltigt datum, flera möjliga pass och ofullständig text.
Fysisk OCR, NFC och övergång till andra chipläsningen behöver provas på telefon.

API-underlag: [Apples DataScanner-delegate](https://developer.apple.com/documentation/visionkit/datascannerviewcontrollerdelegate)
(kontrollerat 2026-10-21).

Efter de två chipläsningarna väljer användaren **Starta ansiktskontrollen**.
Passet kan då läggas undan innan kameran startar. Serverns sessionsgränser gäller
även under väntan. Kameraavbrott och analysfel visas med avgränsade felkoder.

## Status och återkoppling

Efter upplåsning hämtas status automatiskt. Under hämtningen visas ett neutralt
vänteläge. En misslyckad statushämtning visas i vyn med anslutningsråd och
knappen **Hämta status**, utan en modal varning direkt efter Face ID.
Avbruten lokal autentisering ger ingen felruta. Efter godkännande eller nekande
visas en bekräftelse under Legitimera. Ett godkännande innebär inte att
webbtjänsten har slutfört inloggningen. Vid osäkert resultat av en skrivande
åtgärd uppmanas användaren att kontrollera status och Aktivitet innan nytt försök.
Utgångna begäranden går inte att godkänna eller neka från bekräftelsevyn.

Både **Godkänn/Skriv under** och **Neka begäran/Avböj underskrift** ligger fast längst ned i
bekräftelsevyn, även med lång text eller öppet kodtangentbord. Nekande kräver
ingen säkerhetskod. **Stäng** lämnar bara vyn; använd nekandevalet för att
avböja hos tjänsten. Under ett pågående beslut och efter utgång är båda
beslutsvalen inaktiva.

## Begriplighet och tillgänglighet

Ett aktivt ID visar **Legitimera mig** som huvudhandling. Under Legitimera
är QR-skanning huvudvalet; länkinmatning finns i **Öppna en länk i stället**.
Appen läser inte urklippet automatiskt. Samma-telefon-flödet förutsätter att
tjänsten går att nå på telefonen; den lokala labbsidan kräver dator och QR-kod, medan betans testsida
kan nås via publik HTTPS.

Passformuläret har beständiga fältnamn, datumexempel, valbara förberedelser
och ett lokalt kameraprov. Saknade eller felaktigt formaterade uppgifter
markeras först när användaren väljer Läs passet. Fokus flyttas till första
fältet som behöver ändras; inga nätverks-/NFC-anrop görs då. Samma
formatvalidering används för hjälpen och chipets åtkomstnyckel. Datumexempel
innebär inte att ett århundrade härleds från passets tvåsiffriga årtal.

Vid tillgänglighetsstorlek staplas identitetskortets innehåll. Kontrollkoden
visas på två rader och läses siffra för siffra, inklusive inledande nollor.
Kamerans instruktion ligger alltid under förhandsvisningen, även vid stor text, utan att
ändra bildutsnitt, huvudvinklar eller säkerhetskrav. QR-vyn går att rulla.

Detta är förbättringar för provning, inte ett påstående om full tillgänglighet.
Fulla språkversioner, fysisk VoiceOver-provning, alternativ till huvudrörelser
och stödd fysisk minsta enhetsmodell återstår. Simulatorns testfixturer för
layout finns endast i Debug och kan inte aktiveras i Release.

## TrueDepth

TrueDepth ingår inte i fångstflödet. Kameraguiden använder AVFoundation och Vision.

API-underlag för automatisk fångst, kontrollerat 2026-10-30:
[Vision-bildval](https://developer.apple.com/documentation/vision/selecting-a-selfie-based-on-capture-quality),
[DataScanner och lokal stillbild](https://developer.apple.com/documentation/visionkit/datascannerviewcontroller).

### När statusservern inte svarar

Status och registreringsinformation använder 10 sekunders väntetid per
nätanrop (15 sekunders total överföringsgräns). Övriga operationer behåller
60/90 sekunder. **Fortsätt registreringen** är synlig men avstängd medan
status hämtas. **Avbryt hämtningen** avbryter endast statusläsningen och behåller
tidigare känd status, nyckel och spärrbevis utan att bekräfta en ny status. Den kan inte avbryta ett
underskrifts-, godkännande-, kodbytes- eller spärrbeslut. Den ordinarie
registreringen kräver fortfarande aktuell information, samtycken och server.

## Separata anslutningar

Inställningar erbjuder ett uttryckligt byte mellan tidigare anslutning och
Tjipp på folkidentitet.se. Bytet låser appen och kräver ny upplåsning. Den
tidigare nyckelringen `se.openid.wallet.v1`, dess konfiguration och spärrbevis
bevaras. Den nya anslutningen har en separat nyckelring och kräver sin egen
kopplingskod och registrering. Ingen nyckel kopplas till en annan origin.
Tidigare anslutning kan alltid väljas igen; detta är inte spärr eller radering.
Pågående signerade skrivningar och passfångst måste avslutas före byte. En
statusläsning får avbrytas. `WalletRecoveryTests` provar bevarat material,
separata namnrymder, nekad origin, ombyte och skrivgränser.

## Signerade kodval och transportnycklar

Server och app använder version 2 för att sätta eller byta kod och för godkännanden som kräver kod. Appen lägger till 32 slumpbyte vid varje signering. Koden och slumpvärdet skickas endast i det TLS-skyddade slutanropet. Äldre appar kan fortfarande läsa status och spärra. Uppgradera servern innan nya kodoperationer öppnas.

En fysisk release kräver minst två olika, förvaltade EC-nycklar per aktiv värd. Verifiera den aktiva nyckeln genom driftens nyckelförvaltare och provkör reservnyckeln på en separat testadress. Samla deras **publika** nycklar i PEM-format. Kör från appkatalogen, med ett nytt utdatafilnamn:

```sh
python3 scripts/transport_pins.py prepare PassportCapture/Info.plist /tmp/TjippRelease.plist \
  --host api.folkidentitet.se wallet-active.pub wallet-standby.pub \
  --retired api.openid.tensetti.io \
  --host revoke.example.org revoke-active.pub revoke-standby.pub \
  --revocation-url https://revoke.example.org/revoke
```

Ersätt exempeladressen med den oberoende spärrmyndighetens verifierade adress. Ange `--retired` endast för en avvecklad miljö. En privat parningsvärd behöver ett eget `--host`. Ange `INFOPLIST_FILE=/tmp/TjippRelease.plist` i arkivbygget. Byggsteget kontrollerar appens färdiga Info.plist. ATS kontrollerar serverns certifikatkedja och dess publika lövnyckel. Under rotation måste en publicerad appversion redan känna igen nästa nyckel innan servern byter. Prova först reservnyckeln, separat spärr och återställning med en testidentitet.

Spärrbeviset binds till legitimations-ID, exakt plånboksursprung och separat spärradress. För flera miljöer i samma distribution ange `--authority-for VÄRD HTTPS-SPÄRRADRESS` en gång per plånbok. För en tidigare installation krävs en lyckad autentiserad hämtning av spärrkoden efter att drift har förberett den i rätt spärrregister. Verifiera spärr med en syntetisk legitimation när plånbokens värd är otillgänglig.
