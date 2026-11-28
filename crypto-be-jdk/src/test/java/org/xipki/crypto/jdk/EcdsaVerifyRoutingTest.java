// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.crypto.jdk;

import org.junit.After;
import org.junit.Assert;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

/**
 * Tests the routing of the ECDSA verification: by default to the XiPKI provider on all curves
 * it knows, with {@link EcRouting#PROP_NATIVE_ECDSA_VERIFY} like the signing.
 *
 * @author Lijun Liao (xipki)
 */
public class EcdsaVerifyRoutingTest {

  private static final CryptoJdk CRYPTO = new CryptoJdk();

  private static final byte[] MSG = "verify routing".getBytes(StandardCharsets.UTF_8);

  private static final String[] NIST = {"secp256r1", "secp384r1", "secp521r1"};

  private static final String[] BRAINPOOL = {"brainpoolP256r1", "brainpoolP384r1",
      "brainpoolP512r1"};

  @After
  public void clearProperty() {
    System.clearProperty(EcRouting.PROP_NATIVE_ECDSA_VERIFY);
  }

  @Test
  public void testDefaultXipki() throws Exception {
    for (String curve : NIST) {
      PublicKey pk = keyPair(curve).getPublic();
      Assert.assertSame(curve, EcRouting.xipkiProvider(),
          EcRouting.providerForVerify(pk, "SHA256WITHECDSA"));
      // not offered by the XiPKI provider: as for the signing
      Assert.assertSame(curve, EcRouting.jdkProvider(),
          EcRouting.providerForVerify(pk, "NONEwithECDSA"));
    }

    for (String curve : BRAINPOOL) {
      Assert.assertSame(curve, EcRouting.xipkiProvider(),
          EcRouting.providerForVerify(keyPair(curve).getPublic(), "SHA256WITHECDSA"));
    }
  }

  @Test
  public void testNative() throws Exception {
    System.setProperty(EcRouting.PROP_NATIVE_ECDSA_VERIFY, "true");
    for (String curve : NIST) {
      Assert.assertSame(curve, EcRouting.jdkProvider(),
          EcRouting.providerForVerify(keyPair(curve).getPublic(), "SHA256WITHECDSA"));
    }

    // brainpool: the JDK if it supports the curve, otherwise the XiPKI provider
    for (String curve : BRAINPOOL) {
      PublicKey pk = keyPair(curve).getPublic();
      Assert.assertSame(curve, EcRouting.providerFor(pk),
          EcRouting.providerForVerify(pk, "SHA256WITHECDSA"));
    }
  }

  /**
   * The signatures (of SunEC for the NIST curves) are verified in both configurations, and the
   * verification fails for another message.
   */
  @Test
  public void testVerify() throws Exception {
    for (String nativeVerify : new String[]{"false", "true"}) {
      System.setProperty(EcRouting.PROP_NATIVE_ECDSA_VERIFY, nativeVerify);
      for (String[] curves : new String[][]{NIST, BRAINPOOL}) {
        for (String curve : curves) {
          KeyPair kp = keyPair(curve);
          for (String alg : new String[]{"SHA256WITHECDSA", "SHA512WITHECDSA",
              "SHA3-384WITHECDSA"}) {
            Signature signer = CRYPTO.newSignature(alg);
            signer.initSign(kp.getPrivate());
            signer.update(MSG);
            byte[] sig = signer.sign();

            String desc = curve + " " + alg + " native=" + nativeVerify;
            Assert.assertTrue(desc, verify(alg, kp.getPublic(), MSG, sig));
            Assert.assertFalse(desc, verify(alg, kp.getPublic(), new byte[]{1}, sig));
          }
        }
      }
    }
  }

  private static boolean verify(String alg, PublicKey pk, byte[] msg, byte[] sig)
      throws Exception {
    Signature verifier = CRYPTO.newSignature(alg);
    verifier.initVerify(pk);
    verifier.update(msg);
    return verifier.verify(sig);
  }

  private static KeyPair keyPair(String curve) throws Exception {
    KeyPairGenerator kpGen = CRYPTO.newKeyPairGenerator("EC");
    kpGen.initialize(new ECGenParameterSpec(curve));
    return kpGen.generateKeyPair();
  }

}
