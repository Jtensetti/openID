# Sammanhängande driftplattform

Den här profilen är den enda kandidaten för Tjipps samlade drift. Den ersätter
den tidigare SQLite-/socket-vault-kompositionen med PostgreSQL och OpenBao
Transit. Nyregistrering är stängd som standard. Profilen är under verifiering och har inget
tillstånd att utfärda e-legitimationer.

De härledda [leverantörsbilderna](vendor-builds/README.md) tar bort oanvänd
kod och uppdaterar OpenBaos beroenden. Låset binder både de officiella
basbilderna, samtliga byggindata och de valda utbildernas exakta ID:n.
`vendor_images.py` bygger dem i CI och kräver samma ID innan runtimeprovet.
Driftvärden importerar sedan de redan provade bilderna utan ombygge.

Samma version ska kunna granskas och senare importeras utan ombygge. Kod,
lokalt prov, CI-resultat, installerade image-ID:n och formellt driftbeslut är
skilda bevis. Röd leveransgrind stoppar driftsättning.

## Kryptografiska lägen

Ange `TJIPP_FEDERATION_MODE=ec-only` för den privata federationen när alla roller har P-256-nycklar. Kompatibilitetslägets namn är `compatible`. I strikt läge behöver SP-katalogen dessutom `sp-encryption.p12` och `sp-encryption.password`; IdP-katalogen behöver motsvarande publika `sp-encryption.crt`. Samtliga privata kataloger och filer följer behörigheterna nedan. Kör `check.py settings --federation-mode ec-only` när Compose har det läget. Verifieraren får `TJIPP_PASSPORT_POLICY` genom Compose. Använd samma sträng i spärrlisteunderhållet. [Byte av kryptografisk tillit](../../docs/kryptografisk-migration.md)

## Tjänster och gränser

| Tjänst | Identitet | Åtkomst |
| --- | --- | --- |
| postgres | 70:70 | Egen data och TLS/SCRAM-konfiguration; loopback 15432 |
| openbao | 10008:20008 | Egen Raft-data, maskad revisionslogg och TLS; loopback 18210/18211 |
| credential-rotator | 0:0, endast CHOWN | Instansroll till STS; två separata kortlivade sessioner; inga register-, profilnyckel- eller IPC-monteringar |
| verifier | 10001:20010, grupp 20004 | PG-utfärdanderoll, begränsad Transit-token och spärrsocket; stängt insamlings-API 8767 |
| wallet | 10006:20011, grupp 20004 | PG-plånboksroll, egen Transit-token och spärrsocket; appens autentiserings-API 8768 |
| bridge | 10009:20001, grupper 20003/20004 | Egen PG-inloggning/Transit-token; federations- och aviseringssocketar |
| continuity | 10007:20004 | PG-kontrollroll; endast den externa spärrfunktionen via egen AWS-session |
| idp | 10002:20001 | Egna TLS-/signerings-/krypteringsnycklar, separat metadatatillstånd; loopback 9443 |
| sp | 10003:20001 | Egna TLS-/SP-nycklar; loopback 9444 |
| notice-exporter | 10004:20003 | Endast opaka köhändelser via socket och egen SQS-session; inget register eller profilnyckel |

[compose.yaml](compose.yaml) är kördefinitionen. [contract.py](contract.py)
samlar kontrollerade identiteter, monteringar, kommandon och resursgränser.
Alla tre importerade image-ID:n måste vara fullständiga SHA-256-ID:n och
`pull_policy: never` gäller. Gemensam appimage används av åtta tjänster;
PostgreSQL 18.7 (Alpine 3.24) och OpenBao 2.7.2 har egna digestbundna källor. Ett komplett
leveranspaket och passerade bedömningar för samtliga tre images krävs innan release;
den befintliga en-image-importören är inte ett sådant paket.

[Leverantörslåset](vendor-images.lock.json) binder källmanifest, Linux/amd64-image,
version, byggkälla, licens och förväntade Go-binärer. PostgreSQL använder
Alpine-imagens UID 70; denna profil ska initieras i en tom katalog med rätt
ägare. Byt inte ägare eller libc/locale-variant på en befintlig databas utan
ett separat migrationsprov. Övriga äldre komponentprov använder fortfarande
sina egna låsta tjänsteversioner.

Varje tjänst har skrivskyddad rot, borttagna Linux-förmågor, skydd mot
privilegieförhöjning, begränsade resurser och avstängda minnesdumpar.
Endast rotationsprocessen behåller CHOWN för filöverlämning. Inga kodöverlägg,
delade datakataloger eller miljövariabler med permanenta AWS-nycklar ingår.

## Värd, ingress och externa beroenden

Profilen kräver en Linux x86_64-värd med Docker Compose, nftables,
Landlock ABI 3 och seccomp. Alla containrar använder värdens nät.
Nginx enligt [nginx.conf.in](nginx.conf.in) är den publika ingången:
tre olika HTTPS-värdnamn och verifierad TLS till varje bakomliggande tjänst.
Appens `/native/` går till verifieraren och `/wallet/` till plånboken.
Endast ingressens HTTPS och avsedd administration öppnas externt.
Nginx normaliserar appens klientadresshuvud.

[AWS-instruktionen](aws.md) beskriver Stockholm-värden, diskar, IAM och
startskydd. Instansrollen får anta exakt två klientroller. Endast continuity
får anropa den valda spärrfunktionen; endast notice-exporter får skicka till
den valda kön. SDK:n använder enbart respektive paketerade credential-process,
läser en ägarskyddad fil och förnyar den kortlivade sessionen före utgång.
Filbyte sker atomiskt i separata kataloger. Rotatorn läser endast IMDSv2.

Värdens [metadatafilter](metadata_guard.py) blockerar både
`169.254.169.254` och `fd00:ec2::254` för samtliga UID utom root.
[tjipp-metadata.service](tjipp-metadata.service) installerar filtret innan
Docker. [docker-metadata.conf](docker-metadata.conf) kräver enheten och
kontrollerar filtret på nytt vid varje Dockerstart. Värdens rootadministration
och rotator är betrodda. Filseparation och databasroller ersätter inte
oberoende mänsklig kontroll eller HSM.

Separat spärr-API, privat spärrfunktion, DynamoDB-ledger, SQS/felkö,
kontaktbindning och faktisk aviseringsleverans ingår i driftgränsen.
[Spärrstacken](../continuity/README.md) ska ha ett nytt namn-/behörighetsutrymme
med `TestBeta=false`. Återanvänd inte de avvecklade pilotregistren.
Saknad spärrtjänst får inte ersättas med lokal ACTIVE-status.

Den deklarerade summan av tjänsternas minnesgränser är 5248 MiB.
Värdkontrollen kräver ytterligare minst 1024 MiB för värden samt ingen swap.
En 8 GiB-värd är utgångspunkt; ett godkänt kapacitetsprov på verklig värd
återstår. Gränserna är inte en genomströmnings- eller tillgänglighetsgaranti.
En värd och en Raft-nod innebär gemensamma felpunkter. Autoskalning ingår inte;
NFC-/proofingprocessen har avsiktligt en arbetare.

## Privat konfiguration och nycklar

All privat konfiguration ligger utanför repot i `$TJIPP_DIRECTORY`.
`check.py settings` kontrollerar den exakta filuppsättningen, ägare, grupper,
lägen, fasta sökvägar och sammanhängande inställningar. Symboliska länkar,
hårdlänkad konfiguration, delade roller och gamla beta-flaggor avvisas.

För uttryckligen beslutad registrering kan enbart verifieraren sätta
`newRegistrationsEnabled: true` tillsammans med
`enrollmentPolicyFile: /srv/openid/service/enrollment-policy.json`.
Installera då den beslutade [registreringsinformationen](../../docs/registreringsinformation.md)
som `services/verifier/enrollment-policy.json`, ägare 10001:20010, läge 0600.
Kontrollen kräver fullständig, aktuell information och exakt denna sökväg.
Saknad, utgången eller felaktig information stoppar starten. Stängd
registrering ska inte ha någon informationsfil kvar. Appkoppling, App Attest,
passkontroll, biometri och separat aktivering behåller sina krav.
Ett lyckat konfigurationsprov intygar varken beslutets behörighet eller
att informationen är rättsligt bedömd.

| Sökväg | Ägare och läge |
| --- | --- |
| services/{verifier,wallet,bridge,continuity,credential-rotator} | Respektive tjänsts UID:GID; katalog 0700, privata filer 0600 |
| postgres/config, postgres/data | 70:70, 0700; konfigurationsfiler 0600 |
| openbao/config, openbao/data, openbao/audit | 10008:20008, 0700; konfigurationsfiler 0600 |
| ipc/continuity | 10007:20004, 2710 |
| ipc/federation, ipc/notice | 10009:20001 respektive 10009:20003, 2710 |
| aws/continuity, aws/notices | root:20004 respektive root:20003, 2710 |
| aws/*/session.json | Mottagarens UID:GID, 0600; endast kortlivad STS-session |
| federation-idp, federation-sp | 10002:20001 respektive 10003:20001, 0700; filer 0600 |
| federation-state | 10002:20001, 0700; endast metadatatillstånd |
| origins.json, federation.json, public/{idp,sp}.pem | root:root, 0644 |

Tjänsternas exakta filnamn finns i `PRIVATE_FILES` i
[kontraktet](contract.py). Utgå från respektive `*.example.json`.
Databasens anslutningsfil innehåller tjänstens egen inloggning och
`sslmode=verify-full`. Schema och operatorinloggningar provisioneras separat
enligt [PG-instruktionen](../cluster/README.md); tjänsterna skapar dem inte.
Verifierare och plånbok behöver **samma appkopplingskod**, med var sin skyddad
filkopia. Metrics-hemligheter är separata. TLS-nycklar återanvänds inte.

OpenBao startas med TLS och beständig Raft, aldrig `-dev`. Maskad audit till
den privata loggkatalogen deklareras i den skrivskyddade konfigurationen;
den slås inte på genom ett API-anrop. Initiering,
unseal, Transit-nycklar och avgränsade tjänstetokens provisioneras
separat under beslutad nyckelhantering. Starten initierar eller låser inte
upp tjänsten och återfaller inte till rånyckelfil eller root-token.
OpenBao använder inte mlock; värdens swap ska vara avstängd och tjänstens
minnes- och swapgräns ska vara lika. Den gamla inställningen
`disable_mlock` används inte. Se [OpenBaos driftanvisning](https://openbao.org/docs/install/).

Verifierare, plånbok och brygga förnyar sin egen periodiska tjänstetoken även
utan användartrafik. Varje worker startar förnyelsen efter att den har
skapats; ingen förnyelsetråd ärvs från Gunicorns huvudprocess. Token ska vara
orphan, förnybar, utan `default`-/identitetspolicy, med exakt `enroller`
respektive `wallet` och en period om högst en timme. Bryggan och plånboken
har samma avgränsade Transit-policy men **olika tokens och privata filer**.
Förnyelsen ger endast `lookup-self`/`renew-self`, inte rätt att skapa eller
hantera andra tokens. Den använder verifierad TLS och går halva perioden
före nästa förnyelse; misslyckad förnyelse stoppar nyckeloperationer även om
den gamla token ännu inte har löpt ut.
För samma felande token ökas återförsöksfördröjningen från en sekund till
högst 30 sekunder, även vid inkommande trafik. Ett annat värde efter ett
behörigt filbyte kan prövas omedelbart utan att invänta denna fördröjning.

Tokenfilens ägare/läge och eventuellt filbyte kontrolleras även efter att
en lease har hämtats. En behörig operatör kan leverera en ny token genom
ett atomiskt filbyte i samma privata katalog, med befintlig UID:GID och
0600. Ett giltigt byte tas upp utan tjänsteomstart. En utgången eller
återkallad token kan inte återupplivas av klienten; en ny rollbegränsad token
måste utfärdas under beslutad nyckelhantering. Starten skapar inga tokens,
hämtar ingen root-behörighet och gör ingen automatisk unseal.

[OpenBaos tokenmodell](https://openbao.org/docs/concepts/tokens/) och
[self-renew-API](https://openbao.org/docs/api/auth/token/#renew-a-token-self)
beskriver förnyelse och återkallelse. `test_transit_lease.py` provar faktisk
TLS/Raft, tomgång över ursprunglig utgång, nekad förnyelse, återkallelse,
fel roll och atomiskt byte. Kompositionsprovet kontrollerar även den
paketerade tjänsten och dess maskade audit. Detta ersätter inte verklig
unseal-beredskap, maskad loggrotation, nyckelceremoni, bemanning eller
samordnad PG-/Raft-återställning. Rotatorn för AWS-sessioner är en separat
åtkomstkedja. Obevakad produktionsdrift är fortfarande inte godkänd.

### Federation

`federation.json` väljer `private` eller `sweden-connect-sandbox` och monteras
skrivskyddad i IdP, SP och bridge. Inget läge intygar en tillitsnivå.

| Katalog | Exakt filuppsättning |
| --- | --- |
| federation-idp | tls.p12, tls.password, idp.p12, idp.password, encryption.p12, encryption.password, sp.crt, subject-secret |
| federation-sp | tls.p12, tls.password, sp.p12, sp.password, idp.crt, idp-encryption.crt |

PKCS#12 innehåller exakt en privat nyckel med alias `tls`, `idp`,
`encryption` respektive `sp`. Separata lösenordsfiler och `subject-secret`
innehåller 43–128 slumpmässiga URL-säkra tecken. Bevara `subject-secret` över
omstart. Strikt läge kräver P-256 med rätt användning för varje roll. Kompatibilitetsläget medger även RSA om minst 3072 bitar. Interna
TLS-certifikat täcker localhost och 127.0.0.1. TLS, IdP-signering,
IdP-kryptering och SP har olika nycklar. Saknade filer stoppar starten.

Till nginx exporteras endast interna TLS-certifikat:
`/etc/nginx/tjipp-api-tls.crt`, `tjipp-wallet-tls.crt`,
`tjipp-idp-tls.crt` och `tjipp-sp-tls.crt`. Publik HTTPS har separat kedja
och nyckel under `/etc/letsencrypt/live/tjipp/`.

Vid övergång till EC, kör `python3 deployment/production/transport_check.py --directory "$TJIPP_DIRECTORY" --nginx-directory /etc/nginx` mot den förberedda katalogen. Kontrollera sedan samma kommando med `--live` på driftvärden under det godkända bytet. Det provar TLS med rätt värdnamn och varje explicit klientförtroende till verifierare, plånbok, IdP, SP, PostgreSQL och OpenBao. SQL-förbindelsen går via PostgreSQL:s TLS-förhandling. Utskriften innehåller roll och publik SPKI. Kontrollera även den publika ingressen, OIDC-bakkanalen, AWS-tjänsterna och den oberoende spärrdomänen enligt migrationsinstruktionen.

Serverkandidaten kör IdP och SP på Temurin 25 LTS. PostgreSQL 18 erbjuder i första hand X25519MLKEM768 och stöder även X25519 och prime256v1. Det kanoniska CI-provet genomför en riktig hybridförbindelse till var och en av de sex tjänsterna och kontrollerar varje certifikat mot provets publika nyckelmaterial. [PostgreSQLs TLS-inställningar](https://www.postgresql.org/docs/18/runtime-config-connection.html#GUC-SSL-GROUPS)

Efter ett godkänt byte kan driftansvarig köra samma driftkontroll med `--live --require-hybrid` och OpenSSL 3.5 eller senare. Klienten erbjuder endast TLS 1.3 med X25519MLKEM768. Den kräver att gruppen faktiskt förhandlas och kontrollerar samtidigt certifikatkedja, värdnamn och publik nyckel.

Sandboxprofilen hämtar den fasta signerade SAML-SP-feeden från
`https://md.sandbox.swedenconnect.se/metadata/mdx/role/sp.xml` och verifierar
den med certifikatet i jar-filen, SHA-256
`86b5306355636b184de4b0e29c7c417429ece79164fb4680acf0b5f28b1cc0ea`.
Endast testsp1, testsp2 och test-signservice1 under
`https://testclient.sandbox.swedenconnect.se/` tillåts utöver egen SP.
Begäran och appgodkännande binds till exakt mottagare. SP2 får inget
personnummer. Foto, passnummer och interna register-ID:n lämnas inte ut.
Faktiskt externt anslutningsprov återstår. Sweden Connects OIDC-federation
ingår inte här; egen SP:s befintliga OIDC-flöde behålls.

Nyckeladaptern för federation är filbaserad. Kontotjänstens
dokumentunderskrift använder test-CA i processminnet; begränsningarna i
[PDF-instruktionen](../../docs/pdf-underskrift.md) gäller även här.
Detta ger ingen kvalificerad underskrift eller verifierad LoA 1–4.

## Granskad start

1. Slutför leveransgrinden, bedöm samtliga images och bevara källrevision,
   CI-körning, manifesthash, image-ID:n och godkänd konfiguration. Importera
   samma kompletta granskade leverans utan ombygge. Säkerhetskritisk release
   kräver oberoende granskning och behörigt mänskligt beslut.
2. Provisionera privata filer, PG-roller, OpenBao och externa beroenden.
   Inför värdens volym- och metadataenheter före Dockerstart enligt
   [värdinstruktionen](aws.md). Prova startfel och återhämtning.
3. Kontrollera faktiska filer, värden, Compose och ingress:

```sh
export TJIPP_DIRECTORY=/srv/tjipp
export TJIPP_IMAGE_ID=sha256:REPLACE_WITH_VERIFIED_APP_IMAGE_ID
export TJIPP_POSTGRES_IMAGE_ID=sha256:REPLACE_WITH_VERIFIED_POSTGRES_IMAGE_ID
export TJIPP_OPENBAO_IMAGE_ID=sha256:REPLACE_WITH_VERIFIED_OPENBAO_IMAGE_ID
export TJIPP_NOTICE_QUEUE_URL=https://sqs.eu-north-1.amazonaws.com/ACCOUNT/QUEUE
sudo python3 deployment/production/check.py host
sudo python3 deployment/production/check.py settings --directory "$TJIPP_DIRECTORY"
docker compose -f deployment/production/compose.yaml config --format json |
  python3 deployment/production/check.py compose --image-id "$TJIPP_IMAGE_ID" --directory "$TJIPP_DIRECTORY"
sudo python3 deployment/production/ingress.py --directory "$TJIPP_DIRECTORY" > /privat/tjipp-nginx.conf
```

Installera granskad nginxkonfiguration, kör `nginx -t` och prova
certifikatförnyelse. Vid beslutat påslag startas först PG/OpenBao;
behöriga personer låser upp OpenBao. Därefter:

```sh
docker compose -f deployment/production/compose.yaml up -d --wait
docker compose -f deployment/production/compose.yaml ps
```

Kontrollera faktiska image-ID:n, tjänsteidentiteter, rättigheter, blockerad
metadataåtkomst och stängda interna portar. Kör samma syntetiska
inloggnings-/underskrifts-/spärrprov genom ingressen. Prova aviseringsleverans
till en beslutad mottagare; SQS-kvittens bevisar bara kömottagning.
Prova återställning med senare spärrar bevarade och mät avbrottstid.
CI ersätter inte fysisk telefon, verklig registeranslutning, kapacitetsprov,
organisatorisk kontroll, oberoende granskning eller Diggs beslut.

## Automatiska prov

### Inventering av alla tre bilder

`delivery_inventory.py` binder app, PostgreSQL och OpenBao till samma
kompletta kanoniska runtimeprov, källrevision och källträd. Det kräver den
låsta leverantörskällan och bildens uppmätta linux/amd64-ID i Docker,
läser OS-identitet och installerade dpkg-/APK-paket samt kör binärernas
versionskommandon utan nät, driftvolymer eller extra kapabiliteter. Appen
inventeras med sin befintliga Python; den saknar avsiktligt kommandoskal.
För de härledda leverantörsbilderna krävs låsta byggindata och exakt utbilds-ID;
föregående CI-steg kontrollerar basbildens ID och ombyggnadens resultat.
Det är ingen oberoende attestering eller en komplett SBOM.

```sh
python3 deployment/production/delivery_inventory.py \
  --image "$TJIPP_IMAGE_ID" --runtime "$RUNNER_TEMP/canonical-runtime.json" \
  --os-audit "$RUNNER_TEMP/image-os-audit" \
  --vendor-audit "$RUNNER_TEMP/vendor-audit" \
  --output "$RUNNER_TEMP/three-image-inventory.json"
```

Rapporten skiljer `inventoryComplete` från `releaseReady`. Appens befintliga
OS-verifierare återanvänds endast för appen. `audit_vendors.py --output KATALOG`
bedömer de två exakta leverantörsbilderna med den låsta skannern, färsk databas,
alla APK-paket och alla förväntade Go-binärer. Inventering, ofiltrerade fynd,
CycloneDX, skanner-SBOM och hashbundna underlag bevaras. Även lågriskfynd och
fynd utan rättning blockerar tills de har hanterats; inga tillämplighetsundantag
är införda för leverantörerna. Saknad, ofullständig, underkänd och avvisad
bedömning redovisas separat. Inventeringen kan lyckas samtidigt
som `releaseStatus` är `BLOCKED`; `--require-release-ready` nekar då med
felkod 2. Ofullständig inventering ger felkod 1 även utan denna flagga.

CI kräver `--require-release-ready` före paketeringen och behåller
inventeringen även när appens OS-bedömning eller leveransberedskapen
underkänns. Därmed kan den äldre en-image-paketeringen inte fortsätta
enbart för att appens bedömning skulle passera.
Inventeringen exporterar inga bilder. `release_bundle.py` paketerar appen,
PostgreSQL och OpenBao först efter passerade separata bedömningar och det
kompletta runtimeprovet. Appens befintliga importverifiering återanvänds;
leverantörerna kontrolleras även mot sina rårapporter, paketlistor, lås och
SBOM:er. Det yttre manifestet binder samtliga filer och tre image-ID:n till
en revision och ett källträd. `READY_FOR_PACKAGING` är ingen produktionsattest.

CI provar export och återläsning utan ombygge. Main-/manuella körningar och PR:er från samma repository
bevarar `production-image-<revision>` i sju dagar. Hämta manifestets SHA-256
från den betrodda körningen. Använd en separat skyddad katalog och den
granskade kodrevisionen:

```sh
python3 deployment/production/release_bundle.py verify \
  --directory /privat/tjipp-kandidat --expected-revision FULL_COMMIT_SHA \
  --expected-manifest-sha256 SHA256_FRAN_GITHUB_KORNINGEN
python3 deployment/production/release_bundle.py import \
  --directory /privat/tjipp-kandidat --expected-revision FULL_COMMIT_SHA \
  --expected-manifest-sha256 SHA256_FRAN_GITHUB_KORNINGEN
```

Import nekar ofullständiga, ändrade, länkade eller äldre än 24 timmar gamla
paket innan någon bild laddas. Linux/amd64 och ledigt Dockerutrymme för hela
paketet krävs. Samtliga laddade ID:n kontrolleras. Ingen tjänst startas,
ingen konfiguration ändras och inga register eller nycklar återläses.
En underkänd komponent stoppar hela leveransen; en genomförd import ersätter
inte den fullständiga CI-körningen, oberoende granskning eller driftbeslut.

### Konfiguration och runtime

```sh
python3 -m unittest discover -s deployment/production -p 'test_*.py' -v
python3 deployment/test_beta_nginx.py --configuration deployment/production/nginx.conf.in
```

Compose-proven renderar den faktiska filen med Docker och körs obligatoriskt
i Linux-CI. De hoppas uttryckligen över lokalt när Docker saknas.

[runtime_probe.py](runtime_probe.py) kör endast på en disponibel Linux-runner
som root med GITHUB_ACTIONS=true. Det tillför tillfälliga lokala IMDS-adresser,
nftables-regler och syntetiska DNS-/TLS-rötter. **Kör inte på driftvärden eller
en vanlig utvecklingsdator.** Provet startar samma tio tjänster och den
renderade nginxkonfigurationen, kontrollerar verkliga UID/GID, monteringar,
förmågor, minne/swap och metadataisolering för IPv4/IPv6. AWS ersätts av en
lokal TLS-/SigV4-fixtur med endast synligt syntetiska sessioner; inga
AWS-kontoanrop görs. Operator- och identitetsuppgifter är syntetiska.

Rapporten anger faktiskt utfall för stängd registrering, separat API,
kontrollerad aktivering, transaktionell avisering, SAML/OIDC,
SignMessage/SAD/test-CA-PAdES, tjänsteomstart, förseglad OpenBao och extern
spärr utan lokal ACTIVE-reservväg. Ett grönt resultat gäller denna
komponentkedja och dessa felprov, inte leveransgrind, långvarig drift,
AWS-IAM i det verkliga kontot eller godkännande.
