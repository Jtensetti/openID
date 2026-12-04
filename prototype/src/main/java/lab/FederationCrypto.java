package lab;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.*;
import com.nimbusds.jose.jwk.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.interfaces.*;
import java.util.List;

/** Algorithms follow the locally pinned certificate for each role. No header selects a key. */
public final class FederationCrypto {
  private FederationCrypto() {}
  public static boolean ecOnly() {
    return switch (System.getProperty("tjipp.federation.mode", System.getenv().getOrDefault("TJIPP_FEDERATION_MODE", "compatible"))) {
      case "ec-only" -> true;
      case "compatible" -> false;
      default -> throw new IllegalArgumentException("Invalid federation policy");
    };
  }
  static JWSAlgorithm algorithm(X509Certificate certificate) throws Exception {
    var key = certificate.getPublicKey();
    if (key instanceof ECPublicKey ec && Curve.P_256.equals(Curve.forECParameterSpec(ec.getParams()))) return JWSAlgorithm.ES256;
    if (!ecOnly() && key instanceof RSAPublicKey rsa && rsa.getModulus().bitLength() >= 3072) return JWSAlgorithm.RS256;
    throw new IllegalArgumentException("Federation key outside policy");
  }
  static JWK publicJwk(X509Certificate certificate, String kid) throws Exception {
    var alg = algorithm(certificate);
    var key = certificate.getPublicKey();
    if (key instanceof ECPublicKey ec) {
      var builder = new com.nimbusds.jose.jwk.ECKey.Builder(Curve.P_256, ec).algorithm(alg).keyUse(KeyUse.SIGNATURE);
      return builder.keyID(kid == null ? builder.build().computeThumbprint().toString() : kid).build();
    }
    var builder = new com.nimbusds.jose.jwk.RSAKey.Builder((RSAPublicKey)key).algorithm(alg).keyUse(KeyUse.SIGNATURE);
    return builder.keyID(kid == null ? builder.build().computeThumbprint().toString() : kid).build();
  }
  static void checkRole(X509Certificate certificate, String alias) throws Exception {
    var algorithm = algorithm(certificate);
    var usage = certificate.getKeyUsage();
    if (usage == null) return;
    boolean encryption = alias.endsWith("encryption");
    int required = encryption ? (JWSAlgorithm.ES256.equals(algorithm) ? 4 : 2) : 0;
    if (usage.length <= required || !usage[required])
      throw new IllegalArgumentException("Certificate key usage does not permit " + alias);
  }
  public static JWSSigner signer(PublicKey publicKey, PrivateKey privateKey) throws JOSEException {
    if (publicKey instanceof ECPublicKey ec && Curve.P_256.equals(Curve.forECParameterSpec(ec.getParams())))
      return new ECDSASigner(privateKey, Curve.P_256);
    if (!ecOnly() && publicKey instanceof RSAPublicKey rsa && rsa.getModulus().bitLength() >= 3072)
      return new RSASSASigner(privateKey);
    throw new JOSEException("Federation signing key outside policy");
  }
  static List<String> keytool() {
    return ecOnly() ? List.of("-keyalg", "EC", "-groupname", "secp256r1", "-sigalg", "SHA256withECDSA")
        : List.of("-keyalg", "RSA", "-keysize", "3072", "-sigalg", "SHA256withRSA");
  }
  static String recipientAlias() { return ecOnly() ? "sp-encryption" : "sp"; }
}
