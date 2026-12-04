package lab;

import java.util.List;
import org.opensaml.xmlsec.SignatureValidationConfiguration;
import org.opensaml.xmlsec.impl.BasicSignatureValidationConfiguration;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import se.swedenconnect.opensaml.sweid.xmlsec.config.SwedishEidSecurityConfiguration;

public final class LabSecurityConfiguration extends SwedishEidSecurityConfiguration {
  public LabSecurityConfiguration() { this(false); }
  public LabSecurityConfiguration(boolean externalSandbox) {
    if (externalSandbox && FederationCrypto.ecOnly())
      throw new IllegalArgumentException("Sandbox metadata is rooted in RSA; disabled by EC-only policy");
  }
  @Override protected org.opensaml.xmlsec.SignatureSigningConfiguration createDefaultSignatureSigningConfiguration() {
    var policy = (org.opensaml.xmlsec.impl.BasicSignatureSigningConfiguration)super.createDefaultSignatureSigningConfiguration();
    if (FederationCrypto.ecOnly()) {
      policy.setSignatureAlgorithms(List.of(SignatureConstants.ALGO_ID_SIGNATURE_ECDSA_SHA256));
      policy.setSignatureReferenceDigestMethods(List.of(SignatureConstants.ALGO_ID_DIGEST_SHA256));
      policy.setIncludedAlgorithms(List.of(SignatureConstants.ALGO_ID_SIGNATURE_ECDSA_SHA256, SignatureConstants.ALGO_ID_DIGEST_SHA256));
    }
    return policy;
  }
  @Override protected SignatureValidationConfiguration createDefaultSignatureValidationConfiguration() {
    var policy = new BasicSignatureValidationConfiguration();
    policy.setIncludedAlgorithms(FederationCrypto.ecOnly()
        ? List.of(SignatureConstants.ALGO_ID_SIGNATURE_ECDSA_SHA256, SignatureConstants.ALGO_ID_DIGEST_SHA256)
        : List.of(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, SignatureConstants.ALGO_ID_SIGNATURE_ECDSA_SHA256,
            SignatureConstants.ALGO_ID_DIGEST_SHA256));
    return policy;
  }
}
