# Byte av kryptografisk tillit

## Privat federation vid ett RSA-larm

Använd fönstret nedan när beslutet omfattar RSA men fortfarande medger P-256. Ett förbud mot bara en viss passutfärdare eller signerare kan tillämpas separat. Driftsätt samma protokollversion på klient och server.

1. Pausa nya registreringar och pågående utgivning. Registrera vilka accepterade signeringsnycklar, certifikatkedjor, metadata, JWKS och långa sessioner som berörs. Återkalla berörda nycklar och sessioner enligt incidentbeslut.
2. Förbered egna P-256-nycklar per roll. IdP och SP har varsin signeringsnyckel, varsin krypteringsnyckel och egna TLS-nycklar. Byt publika certifikat genom en oberoende autentiserad kanal, kontrollera SPKI och innehav, sätt certifikatens KeyUsage efter ändamålet. Bevara den förvaltade nyckeln för stabila användaridentifierare.
3. Använd `TJIPP_FEDERATION_MODE=ec-only` på båda privata tjänsterna. För OIDC-bakkanalen ska SP även få `TJIPP_OIDC_TLS_PINS` som exakt två olika kommateckenseparerade Base64-värden för SHA-256 av den publika IdP-ingressens aktiva och verifierade reserv-SPKI. Ordinarie TLS-kedja, värdnamn och den extra pinnen måste valideras innan SP sänder klientintyget. I kompatibelt läge accepteras även betrodda RSA-nycklar. I strikt läge är JOSE-signaturerna ES256, XML-signaturerna ECDSA-SHA256 och privat SAML-nyckelöverföring ECDH-ES med AES-nyckelomslag. Den separata syntetiska dokumentundertecknaren använder också P-256 i strikt läge. Verifiera aktuell discovery, JWKS, SAML-metadata, inloggning och både vanlig och PIN-skyddad underskrift med kryptering. Ta bort kvarvarande gammal tillit på båda sidor och vänta ut eller återkalla äldre sessioner.
4. Sweden Connects externa profil kräver stöd för RSA-OAEP. Håll den berörda anslutningen stängd vid ett brett RSA-förbud tills federationen och mottagaren har godkänt och verifierat ett annat förfarande. En ny egen P-256-signatur löser bara signeringsdelen. [Sweden Connect, kryptografiska krav](https://docs.swedenconnect.se/technical-framework/october-2026/02_-_Deployment_Profile_for_the_Swedish_eID_Framework.html)
5. Mät TLS på varje verklig förbindelse. Dokumentera slutlig DNS-adress, var TLS avslutas, värdnamnsvalidering, lövnyckel, signaturalgoritmer i hela förtroendevägen, förhandlad grupp och giltighet. Inkludera app/ingress, eventuella proxylager, IdP/SP och OIDC-bakkanal, verifierare, plånbok, PostgreSQL, OpenBao och oberoende spärr/kö. Byt egna servercertifikat och CA-tillit stegvis på båda sidor. Bekräfta att gammalt förtroende har avvecklats och att ordinarie hälso- och spärrkontroller fortfarande fungerar.

## Pass och redan väntande utgivning

`newRegistrationsEnabled: false` stoppar inkommande registrering. På den uppgraderade databasen pausar en behörig ägare dessutom väntande godkännanden med följande transaktion.

```sql
BEGIN;
UPDATE openid.passport_issuance SET enabled=0 WHERE id=1;
COMMIT;
```

På SQLite heter tabellen `passport_issuance` utan schemanamn. Vid en befintlig PostgreSQL-installation, stoppa utgivande processer, ta och provåterläs en säkerhetskopia och använd rätt schemaversion av [uppgraderingen](../deployment/cluster/passport-policy-upgrade.sql) med felstopp. En uppgradering av en äldre databas eller en återläsning lämnar utgivningen pausad. Gör separat beslut om återöppning.

Verifieraren och CRL-underhållet ska få identisk `TJIPP_PASSPORT_POLICY`. Standard är `ec-rsa`. Välj `ec` för att neka RSA, eller lägg till en eller flera klausuler `;key=<64 små hextecken>` respektive `;oid=<OID>`. Nyckelvärdet är SHA-256 av DER-kodad SubjectPublicKeyInfo. Policyidentiteten är SHA-256 av hela den exakta ASCII-strängen, utan radslut. En annan ordning på klausulerna ger en annan revision. Kontrollera varje berörd utfärdares ankare, dokumentundertecknare och spärrlistans egen undertecknare. Installera en giltig ersättningslista med högre CRL-nummer om nyckeln byts.

För bevis som insamlats efter uppgraderingen kan beslutsansvarig avgränsa omprövning med `passport_evidence.signer_key`, `anchor_key`, algoritmer och policyrevision. Ordinarie rättighets- och gallringsregler gäller. En redan utfärdad identitet utan sådant underlag har okänd ursprungskedja. Besluta om omprövning eller spärr i den oberoende spärrtjänsten. Ett gammalt väntande ärende måste styrkas på nytt under gällande policy. Att fylla i en ny policyrevision på det gamla beviset skulle förstöra spårbarheten.

Verifiera att utgivning nekas under pausen, att spärr fortfarande fungerar och att gammal backup inte kan aktivera en identitet. När ny bevisning och spärrväg har verifierats får ansvarig ändra kontrollradens `policy` till den beslutade 64-siffriga revisionen och `enabled` till 1 i samma transaktion. Öppning för nya registreringar är ett separat beslut.

## iPhone, nyckelrotation och oberoende spärr

Utfärda och prova den uppgraderade appen tillsammans med servern. Äldre appar behöver uppdateras innan innehavaren kan välja PIN eller bekräfta ett PIN-skyddat uppdrag. Biometrisk bekräftelse och status kan provas separat. Spärra aldrig möjligheten att återkalla en legitimation under bytet.

Följ appens bygginstruktion för `transport_pins.py`. För varje kvarvarande värd behövs den aktiva EC-nyckelns publika del och en annan EC-nyckel vars privata del kan användas av driftansvarig vid en verklig rotation. Läs ut den publika delen från skyddad förvaring, verifiera kontroll genom CSR eller provsignering och provkör TLS med reservnyckeln på en separat testadress. För en hanterad ingress krävs en stödd metod att välja den framtida nyckeln. Lås inte in en förmodad leverantörsnyckel. Bevara och testa reservnyckeln i en annan administrativ felzon. Kontrollera certifikatförnyelsens beteende före bytet.

Prova på en fysisk iPhone att båda nycklarna var för sig fungerar med en giltig systembetrodd kedja. Stäng tillfälligt av testplånbokens värd och prova den separata spärrvägens autentiserade kvittens och operatörens återställningsrutin med en syntetisk legitimation. Ersätt en använd reservnyckel i en följande appversion och invänta verifierad utrullning före nästa rotation. En spärrtjänst för en tidigare pilot får bara användas om den styr samma aktiva legitimationsregister.

## Full postkvantmigration

| Etapp | Ansvar | Villkor för att gå vidare |
| --- | --- | --- |
| 1. Inventera och prioritera | Drift och säkerhetsansvarig | För varje dataflöde och signerat bevis finns ägare, livslängd, motpart, nyckeltyp, rot, gamla klienter och återställningsväg. Prioritera personuppgifter som måste vara hemliga länge. |
| 2. Skydda överföring | Nät- och plattformsansvarig | Prova hybrid X25519MLKEM768 på klient, ingress och varje TLS-hopp som stöder det. Registrera faktiskt förhandlad grupp, certifikatkedja, svarstid, fel, meddelandestorlek och nedgraderingsbeteende. Ett hopp med klassisk certifikatsignatur har fortfarande ett separat autentiseringsberoende. |
| 3. Migrera enhet och server | App-, HSM- och serveransvarig | Välj standardiserad PQ-signatur, exempelvis ML-DSA. Prova bibliotek, HSM, Secure Enclave, OS-versioner och backup på fysisk hårdvara. Versionsmärk och bind algoritmer, nycklar, syfte och transaktion till signerade data. Under en dubbel signaturpolicy ska båda signaturerna verifieras. Nyckeln ska registreras medan den gamla tilliten håller. Vid misstänkt kompromiss krävs oberoende omidentifiering. |
| 4. Migrera protokoll och utfärdare | Federationsansvarig och passutfärdare | Förhandla standardiserade algoritmidentifierare och format med varje motpart. Verifiera signatur, nyckeltransport, certifikat, metadata och JOSE/XML i båda riktningar. Acceptera pass enligt verifierbar utfärdarpolicy. För kedjor som saknar betrodd ersättning hålls utgivningen stängd eller flyttas till en separat godkänd omidentifieringsprocess. |
| 5. Spärra, återställ och avveckla | Drift och oberoende granskare | Öva från förlust av både enhet och gammal rot. Återkalla tidigare nycklar även under avbrott, återställ isolerat till nya giltiga nycklar och visa att gamla backuper, sessioner och metadata inte kan återställa utdömd tillit. Kontrollera retention och uppgradering av arkiv och HSM-backuper. |
| 6. Besluta om utrullning | Behörig releaseansvarig | Kräv grön CI, fysiska enhetstest, granskade driftsbevis per förbindelse och verifierad spärr/återställning. Börja med syntetiska ärenden. Vid fel, pausa utgivningen och behåll spärren tillgänglig. En komprometterad nyckel får aldrig återtas som återställningsåtgärd. |

För de sex interna förbindelserna i etapp 2 finns ett körbart prov i [driftinstruktionen](../deployment/production/README.md). Med `transport_check.py --live --require-hybrid` krävs ett verifierat TLS 1.3-svar som uttryckligen anger X25519MLKEM768 för varje förbindelse. Prova separata klienter för publik ingress och externa tjänster.

AES-256-GCM för profiler behålls med korrekt nonce, kontextbindning och skydd för nycklarnas hela livscykel. ML-KEM används för nyckeletablering och ML-DSA för signaturer. P-256 i nuvarande enheter behöver också migreras när hotet omfattar elliptiska kurvor. Kräv stöd på den faktiskt installerade kombinationen av hårdvara och operativsystem före avveckling av en tidigare appversion. [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
