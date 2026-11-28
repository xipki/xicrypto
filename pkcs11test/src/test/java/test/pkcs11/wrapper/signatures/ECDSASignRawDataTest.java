// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package test.pkcs11.wrapper.signatures;

import org.junit.Assume;
import org.junit.Test;
import org.junit.experimental.runners.Enclosed;
import org.junit.runner.RunWith;
import org.xipki.codec.asn1.Asn1Util;
import org.xipki.pkcs11.wrapper.ExtraParams;
import org.xipki.pkcs11.wrapper.Functions;
import org.xipki.pkcs11.wrapper.PKCS11KeyId;
import org.xipki.pkcs11.wrapper.PKCS11Token;
import org.xipki.pkcs11.wrapper.spec.PKCS11KeyPairType;
import org.xipki.pkcs11.wrapper.type.CkMechanism;
import test.pkcs11.wrapper.TestHSMs;

import java.security.MessageDigest;

import static org.xipki.pkcs11.wrapper.PKCS11T.CKF_SIGN;
import static org.xipki.pkcs11.wrapper.PKCS11T.CKK_EC;
import static org.xipki.pkcs11.wrapper.PKCS11T.CKM_ECDSA;
import static org.xipki.pkcs11.wrapper.PKCS11T.ckmCodeToName;

/**
 * Signs some raw data on the token using CKM_RSA_PKCS.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Enclosed.class)
public class ECDSASignRawDataTest {

  /**
   * Nested class Cloudhsm.
   */
  public static class Cloudhsm extends Base {
    @Override
    protected TestHSMs.TestHSM getHSM() {
      return TestHSMs.cloudhsm();
    }
  }

  /**
   * Nested class Luna.
   */
  public static class Luna extends Base {
    @Override
    protected TestHSMs.TestHSM getHSM() {
      return TestHSMs.luna();
    }
  }

  /**
   * Nested class Ncipher.
   */
  public static class Ncipher extends Base {
    @Override
    protected TestHSMs.TestHSM getHSM() {
      return TestHSMs.ncipher();
    }
  }

  /**
   * Nested class Sansec.
   */
  public static class Sansec extends Base {
    @Override
    protected TestHSMs.TestHSM getHSM() {
      return TestHSMs.sansec();
    }
  }

  /**
   * Nested class Tass.
   */
  public static class Tass extends Base {
    @Override
    protected TestHSMs.TestHSM getHSM() {
      return TestHSMs.tass();
    }
  }

  /**
   * Nested class Softhsm.
   */
  public static class Softhsm extends Base {
    @Override
    protected TestHSMs.TestHSM getHSM() {
      return TestHSMs.softhsm();
    }
  }

  /**
   * Nested class Utimaco.
   */
  public static class Utimaco extends Base {
    @Override
    protected TestHSMs.TestHSM getHSM() {
      return TestHSMs.utimaco();
    }
  }

  /**
   * Nested class Xihsm.
   */
  public static class Xihsm extends Base {
    @Override
    protected TestHSMs.TestHSM getHSM() {
      return TestHSMs.xihsm();
    }
  }

  private static abstract class Base extends SignatureTestBase {

    /**
     * The curves to test: {key pair type, order bit length}. Also the curves whose order is much
     * smaller than 2^bitLength, e.g. the brainpool curves: the nonce must be uniformly
     * distributed for them, too.
     */
    private static final Object[][] CURVES = {
        {PKCS11KeyPairType.P256, 256}, {PKCS11KeyPairType.P384, 384},
        {PKCS11KeyPairType.P521, 521}, {PKCS11KeyPairType.BRAINPOOLP256R1, 256},
        {PKCS11KeyPairType.BRAINPOOLP384R1, 384}, {PKCS11KeyPairType.BRAINPOOLP512R1, 512}};

    @Test
    public void execTest() throws Exception {
      int tested = 0;
      for (Object[] curve : CURVES) {
        PKCS11KeyPairType type = (PKCS11KeyPairType) curve[0];
        // the vendors support different curves
        if (getToken().canGenerateKeyPair(type)) {
          execTest(type, (Integer) curve[1]);
          tested++;
        }
      }
      Assume.assumeTrue("no supported curve", tested > 0);
    }

    private void execTest(PKCS11KeyPairType keyPairType, int orderBitSize) throws Exception {
      LOG.info("##################################################");
      LOG.info("generate signature key pair");

      final long mechCode = CKM_ECDSA;
      PKCS11Token token = getToken();

      Assume.assumeTrue("Unsupported mechanism " + ckmCodeToName(mechCode),
          token.supportsMechanism(mechCode, CKF_SIGN));

      final boolean inToken = false;

      // be sure that your token can process the specified mechanism
      CkMechanism signatureMechanism = getSupportedMechanism(mechCode, CKF_SIGN);
      // Some HSM vendors return the ECDSA signature in X.962 format, we need
      // to provide the order bit to covert it to R || S.
      signatureMechanism = new CkMechanism(signatureMechanism.getMechanism(),
          signatureMechanism.getParameters());
      signatureMechanism.setExtraParams(new ExtraParams().ecOrderBitSize(orderBitSize));

      PKCS11KeyId generatedKeyPair = generateKeypair(keyPairType, inToken);
      long generatedPrivateKey = generatedKeyPair.getHandle();

      int[] dataLens = {1057, 10570, 105700};

      for (int dataLen : dataLens) {
        LOG.info("##################################################");
        LOG.info("signing data");
        byte[] dataToBeSigned = randomBytes(dataLen); // hash value
        MessageDigest md = cryptoApi.newMessageDigest("SHA-256");
        byte[] hashValue = md.digest(dataToBeSigned);

        // This signing operation is implemented in most of the drivers
        byte[] signatureValue = token.sign(signatureMechanism, generatedPrivateKey, hashValue);

        LOG.info("The signature value is: {}", Functions.toHex(signatureValue));

        long generatedPublicKey = generatedKeyPair.getPublicKeyHandle();
        // verify with JCE
        jceVerifySignature("SHA256WithECDSA", generatedPublicKey, CKK_EC,
            dataToBeSigned, Asn1Util.dsaSigPlainToX962(signatureValue));

        LOG.info("##################################################");
      }
    }
  }

}
