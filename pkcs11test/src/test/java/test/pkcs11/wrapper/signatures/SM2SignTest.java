// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package test.pkcs11.wrapper.signatures;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.experimental.runners.Enclosed;
import org.junit.runner.RunWith;
import org.xipki.codec.asn1.Asn1Util;
import org.xipki.pkcs11.wrapper.Functions;
import org.xipki.pkcs11.wrapper.PKCS11KeyId;
import org.xipki.pkcs11.wrapper.PKCS11Token;
import org.xipki.pkcs11.wrapper.spec.PKCS11KeyPairType;
import org.xipki.pkcs11.wrapper.type.CkMechanism;
import test.pkcs11.wrapper.TestHSMs;

import java.util.HashSet;
import java.util.Set;

import static org.xipki.pkcs11.wrapper.PKCS11T.CKF_SIGN;
import static org.xipki.pkcs11.wrapper.PKCS11T.CKK_VENDOR_SM2;
import static org.xipki.pkcs11.wrapper.PKCS11T.CKM_VENDOR_SM2_SM3;
import static org.xipki.pkcs11.wrapper.PKCS11T.ckmCodeToName;

/**
 * Signs data on the token using CKM_VENDOR_SM2_SM3, and verifies the signatures with JCE.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Enclosed.class)
public class SM2SignTest {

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

    @Test
    public void execTest() throws Exception {
      final long mechCode = CKM_VENDOR_SM2_SM3;
      PKCS11Token token = getToken();

      Assume.assumeTrue("Unsupported mechanism " + ckmCodeToName(mechCode),
          token.supportsMechanism(mechCode, CKF_SIGN));

      CkMechanism signatureMechanism = getSupportedMechanism(mechCode, CKF_SIGN);

      PKCS11KeyId generatedKeyPair = generateKeypair(PKCS11KeyPairType.SM2, false);
      long privateKey = generatedKeyPair.getHandle();
      long publicKey = generatedKeyPair.getPublicKeyHandle();

      // the signatures of the same data differ: the nonce is random
      Set<String> signatures = new HashSet<>();
      byte[] data = randomBytes(1057);
      int n = 20;
      for (int i = 0; i < n; i++) {
        byte[] sig = token.sign(signatureMechanism, privateKey, data);
        // some HSMs return the plain format r || s
        byte[] x962Sig = (sig.length == 64) ? Asn1Util.dsaSigPlainToX962(sig) : sig;
        jceVerifySignature("SM3WITHSM2", publicKey, CKK_VENDOR_SM2, data, x962Sig);
        signatures.add(Functions.toHex(x962Sig));
      }
      Assert.assertEquals(n, signatures.size());

      // different data lengths
      for (int dataLen : new int[] {0, 1, 10570}) {
        byte[] data2 = randomBytes(dataLen);
        byte[] sig = token.sign(signatureMechanism, privateKey, data2);
        byte[] x962Sig = (sig.length == 64) ? Asn1Util.dsaSigPlainToX962(sig) : sig;
        jceVerifySignature("SM3WITHSM2", publicKey, CKK_VENDOR_SM2, data2, x962Sig);
      }
    }
  }

}
