package lab.idp;

import com.nimbusds.jose.*;
import java.io.IOException;
import java.security.SignatureException;
import org.opensaml.security.x509.X509Credential;
import se.swedenconnect.opensaml.sweid.saml2.signservice.SADFactory;
import se.swedenconnect.opensaml.sweid.saml2.signservice.sap.SAD;

/** Keep the upstream SAD builder and claims. Supply its missing ES256 signing implementation. */
final class EcSadFactory extends SADFactory {
  private final X509Credential credential;
  EcSadFactory(String issuer, X509Credential credential) {
    super(issuer, credential);
    this.credential = credential;
  }
  @Override public String createJwt(SAD sad) throws IOException, SignatureException {
    var header = new JWSHeader.Builder(JWSAlgorithm.ES256).type(JOSEObjectType.JWT).build();
    var jwt = new JWSObject(header, new Payload(sad.toJsonBytes()));
    try {
      jwt.sign(lab.FederationCrypto.signer(credential.getPublicKey(), credential.getPrivateKey()));
      return jwt.serialize();
    } catch (JOSEException e) { throw new SignatureException("SAD signature failed", e); }
  }
}
