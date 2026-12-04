package lab;

import java.net.Socket;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import javax.net.ssl.*;

/** Validate the normal PKIX chain and the provisioned issuer ingress SPKI during the handshake. */
final class PinnedIssuerTls extends X509ExtendedTrustManager {
  private final X509ExtendedTrustManager platform;
  private final Set<String> pins;

  private PinnedIssuerTls(X509ExtendedTrustManager platform, Set<String> pins) {
    this.platform = platform;
    this.pins = pins;
  }

  static SSLSocketFactory configured() throws Exception {
    String value = System.getProperty("tjipp.oidc.tlsPins", System.getenv().getOrDefault("TJIPP_OIDC_TLS_PINS", ""));
    if (value.isEmpty() && !FederationCrypto.ecOnly()) return null;
    var pins = new HashSet<String>();
    for (String item : value.split(",", -1)) {
      byte[] decoded = Base64.getDecoder().decode(item);
      if (decoded.length != 32 || !Base64.getEncoder().encodeToString(decoded).equals(item) || !pins.add(item))
        throw new IllegalArgumentException("Invalid issuer TLS pin");
    }
    if (pins.size() != 2) throw new IllegalArgumentException("Active and standby issuer TLS pins required");
    var factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    factory.init((KeyStore)null);
    var trust = Arrays.stream(factory.getTrustManagers()).filter(X509ExtendedTrustManager.class::isInstance)
        .map(X509ExtendedTrustManager.class::cast).findFirst().orElseThrow();
    var context = SSLContext.getInstance("TLS");
    context.init(null, new TrustManager[]{new PinnedIssuerTls(trust, Set.copyOf(pins))}, null);
    return context.getSocketFactory();
  }

  private void checkLeaf(X509Certificate[] chain) throws CertificateException {
    if (chain == null || chain.length == 0 || !(chain[0].getPublicKey() instanceof ECPublicKey ec))
      throw new CertificateException("Expected a pinned EC issuer ingress");
    var curve = com.nimbusds.jose.jwk.Curve.forECParameterSpec(ec.getParams());
    if (curve == null || !Set.of(com.nimbusds.jose.jwk.Curve.P_256, com.nimbusds.jose.jwk.Curve.P_384,
        com.nimbusds.jose.jwk.Curve.P_521).contains(curve))
      throw new CertificateException("Issuer TLS curve outside policy");
    try {
      byte[] key = MessageDigest.getInstance("SHA-256").digest(chain[0].getPublicKey().getEncoded());
      if (!pins.contains(Base64.getEncoder().encodeToString(key))) throw new CertificateException("Issuer TLS pin mismatch");
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new CertificateException(e);
    }
  }

  @Override public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
    platform.checkServerTrusted(chain, authType); checkLeaf(chain);
  }
  @Override public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
    platform.checkServerTrusted(chain, authType, socket); checkLeaf(chain);
  }
  @Override public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
    platform.checkServerTrusted(chain, authType, engine); checkLeaf(chain);
  }
  @Override public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
    platform.checkClientTrusted(chain, authType);
  }
  @Override public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) throws CertificateException {
    platform.checkClientTrusted(chain, authType, socket);
  }
  @Override public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) throws CertificateException {
    platform.checkClientTrusted(chain, authType, engine);
  }
  @Override public X509Certificate[] getAcceptedIssuers() { return platform.getAcceptedIssuers(); }
}
