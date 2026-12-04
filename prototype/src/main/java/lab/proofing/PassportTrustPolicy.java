package lab.proofing;

import java.security.*;
import java.security.cert.X509Certificate;
import java.security.interfaces.*;
import java.util.*;
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

/** Operator-controlled passive authentication policy, independent of the hash on the data groups. */
final class PassportTrustPolicy {
  static final Set<String> DIGESTS = Set.of("2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.2", "2.16.840.1.101.3.4.2.3");
  private static final Set<String> EC = Set.of("1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4");
  private static final List<String> HASH = List.of("2.16.840.1.101.3.4.2.1","2.16.840.1.101.3.4.2.2","2.16.840.1.101.3.4.2.3");
  private static final List<String> PKCS1 = List.of("1.2.840.113549.1.1.11","1.2.840.113549.1.1.12","1.2.840.113549.1.1.13");
  private final boolean allowRsa;
  private final Set<String> deniedKeys = new HashSet<>(), deniedOids = new HashSet<>();
  final String revision;

  PassportTrustPolicy(String specification) {
    if (specification.length() > 8192) throw new IllegalArgumentException("Passport policy too long");
    var tokens = specification.split(";", -1);
    allowRsa = tokens[0].equals("ec-rsa");
    if (!allowRsa && !tokens[0].equals("ec")) throw new IllegalArgumentException("Unknown passport policy");
    for (int i = 1; i < tokens.length; i++) {
      var rule = tokens[i];
      if (rule.matches("key=[a-f0-9]{64}")) deniedKeys.add(rule.substring(4));
      else if (rule.matches("oid=[0-2](\\.[0-9]{1,10}){1,15}")) deniedOids.add(rule.substring(4));
      else throw new IllegalArgumentException("Invalid passport policy rule");
    }
    revision = fingerprint(specification.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
  }
  static String fingerprint(byte[] value) {
    try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value)); }
    catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
  }
  boolean key(X509Certificate certificate) {
    var key = certificate.getPublicKey();
    var encoded = key.getEncoded();
    var identifier = org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(encoded).getAlgorithm();
    if (deniedKeys.contains(fingerprint(encoded)) || deniedOids.contains(identifier.getAlgorithm().getId()))
      return false;
    if (identifier.getParameters() instanceof org.bouncycastle.asn1.ASN1ObjectIdentifier curve
        && deniedOids.contains(curve.getId())) return false;
    return key instanceof ECPublicKey ec && ec.getParams().getOrder().bitLength() >= 256
        || allowRsa && key instanceof RSAPublicKey rsa && rsa.getModulus().bitLength() >= 2048;
  }
  boolean signature(String oid, byte[] parameters, boolean cms) {
    if (deniedOids.contains(oid)) return false;
    if (EC.contains(oid)) return digest(HASH.get(Integer.parseInt(oid.substring(oid.lastIndexOf('.')+1))-2));
    if (!allowRsa) return false;
    if (PKCS1.contains(oid)) return digest(HASH.get(PKCS1.indexOf(oid)));
    if (cms && "1.2.840.113549.1.1.1".equals(oid)) return true;
    if (!"1.2.840.113549.1.1.10".equals(oid) || parameters == null) return false;
    try {
      var pss = RSASSAPSSparams.getInstance(parameters);
      var hash = pss.getHashAlgorithm().getAlgorithm().getId();
      var mgf = pss.getMaskGenAlgorithm();
      return digest(hash) && !deniedOids.contains(mgf.getAlgorithm().getId())
          && "1.2.840.113549.1.1.8".equals(mgf.getAlgorithm().getId())
          && digest(AlgorithmIdentifier.getInstance(mgf.getParameters()).getAlgorithm().getId())
          && pss.getTrailerField().equals(java.math.BigInteger.ONE);
    } catch (RuntimeException e) { return false; }
  }
  boolean cms(String signatureOid, byte[] parameters, String hashOid) {
    if (!digest(hashOid) || !signature(signatureOid, parameters, true)) return false;
    return !"1.2.840.113549.1.1.1".equals(signatureOid) || !deniedOids.contains(PKCS1.get(HASH.indexOf(hashOid)));
  }
  boolean dataGroupDigest(String name) {
    return switch (name.replace("-", "")) {
      case "SHA256" -> digest(HASH.get(0));
      case "SHA384" -> digest(HASH.get(1));
      case "SHA512" -> digest(HASH.get(2));
      default -> false;
    };
  }
  boolean digest(String oid) { return DIGESTS.contains(oid) && !deniedOids.contains(oid); }
  boolean certificate(X509Certificate cert) {
    return key(cert) && signature(cert.getSigAlgOID(), cert.getSigAlgParams(), false);
  }
}
