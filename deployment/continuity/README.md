# Separat spärrtjänst för pilot

Kopplad till den publika SQLite-betan. Den privata testmiljön migreras inte.
En befintlig credential migreras aldrig automatiskt av mallen.

Det valbara [TestFlight-testläget](../../docs/testflight-beta.md) aktiverar
nya test-ID:n utan kontaktadress och inför beständig slutspärr för det valda
registret. Följ dess införandesteg. Kontaktkontrollen nedan gäller standardläget.

`template.py` genererar CloudFormation för tre Lambda-funktioner, två DynamoDB-
tabeller, en aviseringskö med felkö och ett HTTP-API i en region.
Den publika funktionen får endast uppdatera
spärrtabellen. Den privata funktionen får läsa status och spärra samt, bara
i uttryckligt testläge, villkorat registrera en ny testnyckel och kampanjregeln.
Ingen funktion får ta bort poster eller ändra IAM.
Operatören registrerar en credential genom villkorad `PutItem` med
`attribute_not_exists(credential)`. Ett befintligt spärrbeslut får aldrig skrivas
över. I standardläget ersätter registrering i spärrtjänsten inte ett manuellt
aktiveringsbeslut. TestFlight-läget binder samma registrering till sin
automatiska aktivering enligt kampanjvillkoren.

Tabellen använder kryptering i vila, raderingsskydd och punktåterställning.
Spärrposter har ingen TTL. Återställning av **denna** tabell kräver separat
avstämning av senare spärrar; återställ inte en äldre tabell direkt som auktoritet.
En gammal lokal wallet-backup måste alltid kontrolleras mot den aktuella tabellen.

## Gränssnitt

Privat Lambda-anrop, autentiserat med IAM:

```json
{"operation":"status","credential":"64 lowercase hex characters"}
```

Operationen `revoke` spärrar permanent och kan skapa en spärrpost även om en
credential ännu inte är registrerad. Svaret innehåller samma credential och
`ENABLED`, `REVOKED` eller `UNKNOWN`. `UNKNOWN` ger aldrig åtkomst.
Läsningar är starkt konsistenta och klienten cachar inte positiva besked.
En legitimering som redan pågår när spärren skrivs kan ha läst föregående status;
slutlig konsumtion och sessionsanvändning måste därför kontrollera status igen.

Publik `POST /revoke` kräver JSON med `credential`, `token` och `confirm: true`.
Token skapas med `secrets.token_urlsafe(32)` vid separat registrering. Endast dess
SHA-256-hash lagras som `token_hash`. Den är endast ett spärrbevis, aldrig ett
återställnings- eller aktiveringsbevis. Spärrkod får inte ligga i URL eller logg.
Fel kod och okänd credential ger samma svar. GET ändrar ingenting. Upprepad
korrekt spärr är tillåten och ändrar inte den ursprungliga spärrtidpunkten.

## Aviseringskö i standardläget

`verification/notices.py` lägger aviseringspost och ID-aktivering i samma
SQLite-transaktion. Kontaktversion och granskningsreferens ska först bindas
separat av operatören. Kontaktversionen är oföränderlig. Kön innehåller inga
adresser, passuppgifter eller spärrkoder. Exportens stabila händelse-ID följer
med vid omförsök. Transportkvittens betecknas `QUEUED`, inte levererat.
Efter fem misslyckade exportförsök behövs operativ åtgärd.
Betans aviserare når bara utboxens särskilda Unix-socket. Bryggan äger
transaktionerna; aviseraren monterar varken register eller profilnyckel.
Se [processernas åtkomst](../README.md#processer-och-nycklar-i-betan).
Exportören håller inget SQLite-skrivlås under SQS-anropet. Dubbletter med
samma händelse-ID kan uppstå vid samtidig export eller avbrott före kvittens;
konsumenten ska avduplicera dem.

## Tester och kvarvarande arbete

```sh
python3 -m unittest discover -s deployment/continuity -p 'test_*.py' -v
python3 -m unittest discover -s verification -p test_revocation.py -v
python3 -m unittest discover -s verification -p test_notices.py -v
python3 deployment/continuity/template.py > /tmp/openid-continuity.json
```

Lokala tester använder syntetiska identiteter, injicerad kryptostubb och en
atomisk tabellmodell. De är inte prov av NFC, signaturer eller AWS-behörigheter.
Mallen använder AWS Python 3.12-runtime. Före pilotens skyddade ID-trafik ska
`SdkLayerArn` peka på en versionslåst Lambda-layer byggd från
`deployment/aws/requirements.lock`, inklusive dess licenser och SBOM. Utan detta
är mallen en isolerad integrationsmiljö med AWS medföljande SDK.

Verifierat i pilotens AWS-miljö med en separat syntetisk wallet: manuell
aktivering, enhetssignerad kodutlämning, köexport och SES-kvittens. Spärr via
det publika API:t fungerade när betans verifierare, brygga och exportör var
stoppade. En ny wallet-process med gammal lokal ACTIVE-status nekade ny
legitimering, befintlig federationssession och konsumtion av en ännu giltig
godkänd begäran efter spärren. Detta är inte ett prov av verklig passkontroll
eller av fysisk iPhone över mobilnät.

Kvar innan användare kan förlita sig på tjänsten:

- Prova separat spärrkod i en sammanhängande fysisk kedja med stoppad
  verifierare. Funktionen finns i den [aktuella appen](../../ios/README.md#utgåvor);
  installation och syntetiska prov ersätter inte detta driftprov.
- Provkör SQS/SES med rätt kontaktbindning och säkerställ att operatören tar emot
  vidarebefordrade studsar/klagomål. `ACCEPTED` är inte leveransbevis.
- Ändamålsenlig separat kontaktkontroll; verifierad e-postadress bevisar inte ensam
  att adressen tillhör den passkontrollerade personen.
- Sammanhängande användarprov av SAML/OIDC och återstart efter driftavbrott.
  Övervakning, operativ felhantering och oberoende granskning.

API:t begränsas till 0,1 anrop/sekund med burst 5. Lambda har två samtidiga
körningar per funktion, 512 MB minne och tabellerna max fem läs-/skrivenheter
per sekund. Minnet ger även CPU-utrymme för det låsta SDK:ts start; 128 MB
gav timeout i den verkliga miljön. Ingen provisionerad samtidighet används.
Det begränsar resursanvändning men är ingen garanterad fakturagräns och kan
begränsa tillgänglighet vid missbruk. Inga request-body-loggar skapas. CloudWatch
standardmätvärden finns; egna diagnostikloggar och larm återstår.

## Koppla verifierare, brygga och app

`configured_wallet` används av `serve.py`, `saml_bridge.py` och `wallet_cli.py`.
Sätt `OPENID_CONTINUITY_CONFIG` till en absolut, vanlig fil med mode 0600:

```json
{"version":1,"region":"eu-north-1","backendFunction":"arn:aws:lambda:eu-north-1:123456789012:function:your-backend"}
```

Använd `deployment/continuity-compose.yaml` tillsammans med `beta-compose.yaml`.
Sätt också `OPENID_NOTICE_QUEUE_URL` till stackens `NoticeQueueUrl`. Serverrollen
behöver endast `lambda:InvokeFunction` för backendfunktionen och `sqs:SendMessage`
för den kön. Den får inte skriva kontakt- eller aktiveringsposter i DynamoDB.
Notifieringsexportören går på testservern; kökonsumenten går separat i Lambda.
En ännu ej exporterad utkorgspost väntar till nästa serverstart. Vid ordnad
avstängning måste utkorgen därför tömmas och eventuella fel hanteras före stopp.

En migrerad wallet får en `wallet.continuity-required`-markör. Gamla lokala
kommandon utan konfiguration vägrar öppna den. Driftkonfigurationen måste också
bevaras separat från databasbackuper; markören ersätter inte det kravet.
Återställ endast kod som förstår och kräver kontinuitetskonfigurationen.
`recovery.py backup` bevarar markören utan att öppna Wallet eller anropa den
oberoende tjänsten. `recovery.py restore --require-continuity` bevarar eller
skapar kravet även för äldre kopior.
[Separat förankrad återställningsbindning](../../docs/aterstallningsbindning.md)
krävs också; ett bundet kontinuitetskrav består även om markörfilen tappats.
Använd flaggan vid driftåterställning,
och anslut den återställda noden till den aktuella spärrtjänsten, aldrig till
en äldre kopia av dess tabell. Saknad konfiguration måste stoppa tjänstestart.
En äldre programversion utan markörkontroll får inte återtas efter migration.

Vid serverstart återstartas de tre containrarna med `unless-stopped`.
Konfiguration, databas, identitetsnyckel och markör måste finnas kvar på den
beständiga disken. Kontrollera tjänsternas status efter varje återstart.
Testserverns aktuella slutdatum finns i [betans driftplan](../README.md#betans-öppettider).

Operatören förbereder en kontakt med `continuity_operator.py`, separat IAM-
behörighet till de två tabellerna och flaggan `--independently-verified-contact`.
E-post läses från stdin, inte kommandoraden. Granskningsreferensen ska motsvara
en verkligt genomförd separat kontroll. Verktyget aktiverar aldrig ett ID.
Remote registrering använder villkorade, atomiska skrivningar. Om ett svar
försvinner jämförs oföränderliga poster; inga spärrar eller kontakter skrivs över.
Därefter görs det vanliga manuella aktiveringsbeslutet med `wallet_cli.py`.
SES är fortfarande i testläge: varje mottagaradress måste dessutom vara
verifierad hos SES före aktivering. Detta ersätter inte den separata
person–kontaktkontrollen. Ett misslyckat leveransförsök får aldrig räknas som
en levererad avisering.

Operatören kontrollerar utkorgsposter med fem misslyckade försök, aviseringsköns
ålder, felkön och SES-studsar. En post i felkön ska utredas innan den skickas om;
behåll samma händelse-ID och kontaktversion. Ändra inte adressen på ett redan
beslutat utskick. Automatiska driftlarm och dokumenterad bemanning återstår.

Spärrhemligheten lagras krypterad med befintligt AES-GCM-bibliotek och egen
AAD-domän i wallet. Endast dess hash går till spärrtabellen. Efter separat
kontaktbindning lämnas koden ut i en enhetssignerad snapshot. Den nya iPhone-
appen binder koden till registrerings-ID och publik betaorigin, lagrar den i
icke-synkroniserad Keychain och kan spärra direkt över HTTPS efter lokal
användarverifiering. HTTP-omdirigeringar tillåts inte. Privat serverkonfiguration
och privata ID:n flyttas aldrig automatiskt till den publika tjänsten.

`GET /revoke` visar ett enkelt formulär utan skript eller spårning. POST kräver
spärrkod och uttrycklig bekräftelse. Koden får inte läggas i länkar. Appen låter
innehavaren spara den utanför telefonen för användning vid förlorad enhet.

Källor: [DynamoDB konsistens](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.ReadConsistency.html),
[villkorade uppdateringar](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_UpdateItem.html),
[SES testläge](https://docs.aws.amazon.com/ses/latest/dg/request-production-access.html).

## Egen spärradress för appen

[Domänmallen](revocation-domain.json) ansluter en regional HTTPS-adress till ett befintligt HTTP-API och dess befintliga stage. Kontrollera först att API:ts publika Lambda och den aktiva kontinuitetstjänstens Lambda använder samma spärrregister och rätt driftläge. En nyskapad tabell skulle lämna befintliga legitimationer utanför spärren.

Förbered en egen P-256-nyckel för spärrdomänen och en separat användbar reserv under spärransvarigs kontroll. Skaffa ett giltigt certifikat i API:ts region. Kontrollera nyckeltyp och SPKI mot öppningsunderlaget före import och före DNS-byte. Förhandsgranska en CloudFormation change set med det befintliga API-ID:t, stage, domän och regionalt ACM-certifikat. Mallen skapar en domän och API-mappning. DNS förvaltas separat. Kontrollera den framräknade regionala måladressen, aktivera DNS efter beslut och verifiera publik TLS och en positiv, legitimationsbunden JSON-kvittens i en provmiljö. Prova även reservnyckeln och spärr från en fysisk telefon med plånboksservern avstängd. Publicera de två verifierade publika SPKI-pinnarna i rätt appversion. [AWS om regionala anpassade domäner](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-regional-api-custom-domain-create.html)
