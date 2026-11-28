// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package test.pkcs11.wrapper.basics;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.experimental.runners.Enclosed;
import org.junit.runner.RunWith;
import org.xipki.codec.asn1.Asn1Util;
import org.xipki.pkcs11.wrapper.PKCS11Exception;
import org.xipki.pkcs11.wrapper.PKCS11Key;
import org.xipki.pkcs11.wrapper.PKCS11KeyId;
import org.xipki.pkcs11.wrapper.PKCS11KeyPair;
import org.xipki.pkcs11.wrapper.PKCS11Token;
import org.xipki.pkcs11.wrapper.attrs.AttributeTypes;
import org.xipki.pkcs11.wrapper.attrs.Template;
import org.xipki.pkcs11.wrapper.spec.PKCS11KeyPairSpec;
import org.xipki.pkcs11.wrapper.spec.PKCS11KeyPairType;
import org.xipki.pkcs11.wrapper.spec.PKCS11SecretKeySpec;
import org.xipki.pkcs11.wrapper.type.CkMechanism;
import test.pkcs11.wrapper.TestBase;
import test.pkcs11.wrapper.TestHSMs;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.List;

import static org.xipki.pkcs11.wrapper.PKCS11T.CKF_GENERATE;
import static org.xipki.pkcs11.wrapper.PKCS11T.CKF_SIGN;
import static org.xipki.pkcs11.wrapper.PKCS11T.CKK_AES;
import static org.xipki.pkcs11.wrapper.PKCS11T.CKK_GENERIC_SECRET;
import static org.xipki.pkcs11.wrapper.PKCS11T.CKM_AES_KEY_GEN;
import static org.xipki.pkcs11.wrapper.PKCS11T.CKM_ECDSA;
import static org.xipki.pkcs11.wrapper.PKCS11T.CKM_EDDSA;
import static org.xipki.pkcs11.wrapper.PKCS11T.CKM_SHA256_HMAC;
import static org.xipki.pkcs11.wrapper.PKCS11T.CKM_SHA256_RSA_PKCS;
import static org.xipki.pkcs11.wrapper.PKCS11T.CKO_SECRET_KEY;
import static org.xipki.pkcs11.wrapper.PKCS11T.CKR_FUNCTION_NOT_SUPPORTED;

/**
 * Token operations on each (simulated) HSM: importing keys and using them, the object management
 * (search by id and label, copy, attributes, destroy), secret keys, multi-part signing, and the
 * token information.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Enclosed.class)
public class TokenOperationsTest {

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

  private abstract static class Base extends TestBase {

    private static final byte[] DATA = "data to be signed".getBytes(StandardCharsets.UTF_8);

    /**
     * Imports JCE key pairs, signs with the imported private key on the token, and verifies with
     * the JCE public key.
     */
    @Test
    public void testImportKeyPairAndSign() throws Exception {
      PKCS11Token token = getToken();

      KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
      rsaGen.initialize(2048);
      KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
      ecGen.initialize(new ECGenParameterSpec("secp256r1"));

      Object[][] cases = {
          {PKCS11KeyPairType.RSA2048, rsaGen.generateKeyPair(), CKM_SHA256_RSA_PKCS,
              "SHA256withRSA"},
          {PKCS11KeyPairType.P256, ecGen.generateKeyPair(), CKM_ECDSA, "SHA256withECDSA"},
          {PKCS11KeyPairType.ED25519, KeyPairGenerator.getInstance("Ed25519").generateKeyPair(),
              CKM_EDDSA, "Ed25519"}};

      int tested = 0;
      for (Object[] c : cases) {
        PKCS11KeyPairType type = (PKCS11KeyPairType) c[0];
        KeyPair kp = (KeyPair) c[1];
        long mech = (Long) c[2];
        if (!token.supportsMechanism(mech, CKF_SIGN)) {
          continue;
        }

        String label = "import-" + type + "-" + randomHex();
        PKCS11KeyPairSpec spec = new PKCS11KeyPairSpec().keyPairType(type)
            .id(randomBytes(16)).label(label).token(false).signVerify(true);
        PKCS11KeyPair p11Kp;
        try {
          p11Kp = token.importKeyPair(kp.getPrivate(), kp.getPublic(), spec);
        } catch (Exception e) {
          // the vendor does not support the import of this key type
          continue;
        }

        try {
          byte[] input = (mech == CKM_ECDSA)
              ? MessageDigest.getInstance("SHA-256").digest(DATA) : DATA;
          byte[] sig = token.sign(getSupportedMechanism(mech, CKF_SIGN), p11Kp.getPrivateKey(),
              input);
          if (mech == CKM_ECDSA && sig.length == 64) {
            sig = Asn1Util.dsaSigPlainToX962(sig);
          }
          Assert.assertTrue(type + ": signature", verify((String) c[3], kp.getPublic(), sig));

          // the key value was known outside the token
          Template attrs = token.getAttrValues(p11Kp.getPrivateKey(), new AttributeTypes()
              .local().alwaysSensitive().neverExtractable());
          Assert.assertEquals(type + ": CKA_LOCAL", Boolean.FALSE, attrs.local());
          Assert.assertEquals(type + ": CKA_ALWAYS_SENSITIVE", Boolean.FALSE,
              attrs.alwaysSensitive());
          Assert.assertEquals(type + ": CKA_NEVER_EXTRACTABLE", Boolean.FALSE,
              attrs.neverExtractable());
          tested++;
        } finally {
          token.destroyObjects(p11Kp.getPrivateKey(), p11Kp.getPublicKey());
        }
      }
      Assume.assumeTrue("no key type could be imported and used", tested > 0);
    }

    /** Imports a public key alone. */
    @Test
    public void testImportPublicKey() throws Exception {
      PKCS11Token token = getToken();
      KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
      ecGen.initialize(new ECGenParameterSpec("secp256r1"));
      KeyPair kp = ecGen.generateKeyPair();

      byte[] id = randomBytes(16);
      String label = "pubkey-" + randomHex();
      PKCS11KeyPairSpec spec = new PKCS11KeyPairSpec().keyPairType(PKCS11KeyPairType.P256)
          .id(id).label(label).token(false).verify(true);
      long hPk;
      try {
        hPk = token.importPublicKey(kp.getPublic(), spec);
      } catch (Exception e) {
        Assume.assumeNoException("import of public key not supported", e);
        return;
      }

      try {
        Assert.assertTrue(token.objectExistsByIdLabel(id, label));
        Assert.assertEquals(hPk, token.getKeyId(id, label).getHandle());
      } finally {
        token.destroyObject(hPk);
      }
      Assert.assertFalse(token.objectExistsByIdLabel(id, label));
    }

    /**
     * Search by id and label, copy, attributes and destroy, on a generated secret key.
     */
    @Test
    public void testObjectManagement() throws Exception {
      PKCS11Token token = getToken();
      Assume.assumeTrue(token.supportsMechanism(CKM_AES_KEY_GEN, CKF_GENERATE));

      byte[] id = randomBytes(16);
      String label = "aes-" + randomHex();
      PKCS11KeyId keyId = token.generateKey(new PKCS11SecretKeySpec().keyType(CKK_AES)
          .valueLen(32).id(id).label(label).token(false).encrypt(true).decrypt(true));
      long hKey = keyId.getHandle();

      Long hCopy = null;
      try {
        // search
        Assert.assertTrue(token.labelExists(label));
        Assert.assertTrue(token.objectExistsByIdLabel(id, label));
        Assert.assertTrue(token.objectExistsByIdLabel(id, null));
        Assert.assertTrue(token.objectExistsByIdLabel(null, label));
        Assert.assertEquals(hKey, token.getKeyId(id, label).getHandle());
        Assert.assertEquals(hKey, token.getKeyId((long) CKO_SECRET_KEY, id, null).getHandle());
        PKCS11Key key = token.getKey(id, label);
        Assert.assertNotNull(key);
        Assert.assertEquals(keyId, key.id());
        Assert.assertNotNull(token.getKey(keyId));

        Template byLabel = new Template().label(label);
        long[] found = token.findAllObjects(byLabel);
        Assert.assertArrayEquals(new long[] {hKey}, found);
        List<Long> objects = token.getObjects(byLabel, 10);
        Assert.assertEquals(List.of(hKey), objects);

        // copy with a new label, if the HSM supports C_CopyObject (xihsm does not)
        String copyLabel = label + "-copy";
        long hTarget = hKey;
        try {
          hCopy = token.copyObject(hKey, new Template().label(copyLabel));
          Assert.assertTrue(token.labelExists(copyLabel));
          hTarget = hCopy;
        } catch (PKCS11Exception e) {
          Assert.assertEquals(CKR_FUNCTION_NOT_SUPPORTED, e.errorCode());
        }

        // change the label
        String oldLabel = (hCopy == null) ? label : copyLabel;
        String newLabel = label + "-renamed";
        token.setAttributeValues(hTarget, new Template().label(newLabel));
        Template attrs = token.getAttrValues(hTarget, new AttributeTypes().label());
        Assert.assertEquals(newLabel, attrs.label());
        Assert.assertFalse(token.labelExists(oldLabel));
        Assert.assertNotNull(token.getDefaultAttrValues(hTarget));
        if (hCopy == null) {
          // restore the label for the checks below
          token.setAttributeValues(hKey, new Template().label(label));
        }

        // a unique id: no object has it yet
        byte[] uniqueId = token.generateUniqueId(new Template().class_((long) CKO_SECRET_KEY), 8);
        Assert.assertEquals(8, uniqueId.length);
        Assert.assertFalse(token.objectExistsByIdLabel(uniqueId, null));
      } finally {
        if (hCopy != null) {
          token.destroyObjects(List.of(hCopy));
        }
      }

      // destroy by id and label
      Assert.assertEquals(1, token.destroyObjectsByIdLabel(id, label));
      Assert.assertFalse(token.labelExists(label));
      Assert.assertNull(token.getKeyId(id, label));
    }

    /**
     * Imports an HMAC key, and compares the MAC computed on the token with JCE.
     */
    @Test
    public void testImportSecretKeyAndMac() throws Exception {
      PKCS11Token token = getToken();
      Assume.assumeTrue(token.supportsMechanism(CKM_SHA256_HMAC, CKF_SIGN));

      byte[] keyValue = randomBytes(32);
      PKCS11KeyId keyId = token.importSecretKey(keyValue, new PKCS11SecretKeySpec()
          .keyType(CKK_GENERIC_SECRET).id(randomBytes(16)).label("hmac-" + randomHex())
          .token(false).sign(true).verify(true));
      try {
        byte[] mac = token.sign(new CkMechanism(CKM_SHA256_HMAC), keyId.getHandle(), DATA);
        Mac jceMac = Mac.getInstance("HmacSHA256");
        jceMac.init(new SecretKeySpec(keyValue, "HmacSHA256"));
        Assert.assertArrayEquals(jceMac.doFinal(DATA), mac);
      } finally {
        token.destroyKeyQuietly(keyId);
      }
    }

    /**
     * Data larger than the maximal message size is signed in multiple parts.
     */
    @Test
    public void testMultipartSign() throws Exception {
      PKCS11Token token = getToken();
      Assume.assumeTrue(token.supportsMechanism(CKM_SHA256_RSA_PKCS, CKF_SIGN));
      CkMechanism mech = getSupportedMechanism(CKM_SHA256_RSA_PKCS, CKF_SIGN);
      Assume.assumeTrue(token.supportsMultipart(mech, CKF_SIGN));

      PKCS11KeyId keyId = generateKeypair(PKCS11KeyPairType.RSA2048, false);
      PublicKey jcePk = generateJCEPublicKey(keyId.getPublicKeyHandle(), keyId.getKeyType());
      int oldMax = token.getMaxMessageSize();
      try {
        token.setMaxMessageSize(256);
        byte[] data = randomBytes(5000);
        byte[] sig = token.sign(mech, keyId.getHandle(), data);
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(jcePk);
        verifier.update(data);
        Assert.assertTrue(verifier.verify(sig));
      } finally {
        token.setMaxMessageSize(oldMax);
        token.destroyKey(keyId);
      }
    }

    /**
     * Generates keys with many attributes, and reads them back: the token stores what was
     * requested, and sets the derived attributes (CKA_LOCAL, CKA_ALWAYS_SENSITIVE,
     * CKA_NEVER_EXTRACTABLE).
     */
    @Test
    public void testKeyAttributesRoundTrip() throws Exception {
      PKCS11Token token = getToken();
      Assume.assumeTrue(token.canGenerateKeyPair(PKCS11KeyPairType.RSA2048));

      byte[] id = randomBytes(16);
      String label = "attrs-" + randomHex();
      PKCS11KeyId keyId = token.generateKeyPair(new PKCS11KeyPairSpec()
          .keyPairType(PKCS11KeyPairType.RSA2048).id(id).labels(label, label + "-pub")
          .token(false).private_(true).sensitive(true).extractable(false).modifiable(true)
          .signVerify(true).decryptEncrypt(true));
      try {
        Template sk = token.getAttrValues(keyId.getHandle(), new AttributeTypes()
            .label().id().private_().sensitive().extractable().modifiable().sign().decrypt()
            .local().alwaysSensitive().neverExtractable().keyType().class_());
        Assert.assertEquals(label, sk.label());
        Assert.assertArrayEquals(id, sk.id());
        Assert.assertEquals(Boolean.TRUE, sk.private_());
        Assert.assertEquals(Boolean.TRUE, sk.sensitive());
        Assert.assertEquals(Boolean.FALSE, sk.extractable());
        Assert.assertEquals(Boolean.TRUE, sk.modifiable());
        Assert.assertEquals(Boolean.TRUE, sk.sign());
        Assert.assertEquals(Boolean.TRUE, sk.decrypt());
        Assert.assertEquals(Boolean.TRUE, sk.local());
        Assert.assertEquals(Boolean.TRUE, sk.alwaysSensitive());
        Assert.assertEquals(Boolean.TRUE, sk.neverExtractable());

        Template pk = token.getAttrValues(keyId.getPublicKeyHandle(), new AttributeTypes()
            .label().id().verify().encrypt().modulusBits().publicExponent());
        Assert.assertEquals(label + "-pub", pk.label());
        Assert.assertArrayEquals(id, pk.id());
        Assert.assertEquals(Boolean.TRUE, pk.verify());
        Assert.assertEquals(Boolean.TRUE, pk.encrypt());
        Assert.assertEquals(java.math.BigInteger.valueOf(65537), pk.publicExponent());
      } finally {
        token.destroyKey(keyId);
      }

      // a secret key
      Assume.assumeTrue(token.supportsMechanism(CKM_AES_KEY_GEN, CKF_GENERATE));
      byte[] aesId = randomBytes(16);
      String aesLabel = "attrs-aes-" + randomHex();
      PKCS11KeyId aesKeyId = token.generateKey(new PKCS11SecretKeySpec().keyType(CKK_AES)
          .valueLen(16).id(aesId).label(aesLabel).token(false).sensitive(true)
          .extractable(true).encrypt(true).decrypt(true).wrap(true).unwrap(true));
      try {
        Template attrs = token.getAttrValues(aesKeyId.getHandle(), new AttributeTypes()
            .label().id().sensitive().extractable().encrypt().decrypt().wrap().unwrap()
            .valueLen().neverExtractable().local());
        Assert.assertEquals(aesLabel, attrs.label());
        Assert.assertArrayEquals(aesId, attrs.id());
        Assert.assertEquals(Boolean.TRUE, attrs.sensitive());
        Assert.assertEquals(Boolean.TRUE, attrs.extractable());
        Assert.assertEquals(Boolean.TRUE, attrs.encrypt());
        Assert.assertEquals(Boolean.TRUE, attrs.decrypt());
        Assert.assertEquals(Boolean.TRUE, attrs.wrap());
        Assert.assertEquals(Boolean.TRUE, attrs.unwrap());
        Assert.assertEquals(Boolean.FALSE, attrs.neverExtractable());
        Assert.assertEquals(Boolean.TRUE, attrs.local());
      } finally {
        token.destroyKey(aesKeyId);
      }
    }

    /**
     * A token object is stored and restored by the HSM (xihsm re-encodes it on update): the
     * stored read-only attributes, e.g. CKA_ALWAYS_SENSITIVE = CK_FALSE of a non-sensitive key,
     * must be restorable.
     */
    @Test
    public void testUpdateNonSensitiveTokenKey() throws Exception {
      PKCS11Token token = getToken();
      Assume.assumeTrue(token.supportsMechanism(CKM_AES_KEY_GEN, CKF_GENERATE));

      byte[] id = randomBytes(16);
      String label = "nonsensitive-" + randomHex();
      PKCS11KeyId keyId = token.generateKey(new PKCS11SecretKeySpec().keyType(CKK_AES)
          .valueLen(16).id(id).label(label).token(true).sensitive(false).extractable(true)
          .encrypt(true).decrypt(true));
      try {
        String newLabel = label + "-renamed";
        token.setAttributeValues(keyId.getHandle(), new Template().label(newLabel));
        Template attrs = token.getAttrValues(keyId.getHandle(), new AttributeTypes()
            .label().id().alwaysSensitive().neverExtractable().sensitive());
        Assert.assertEquals(newLabel, attrs.label());
        Assert.assertArrayEquals(id, attrs.id());
        Assert.assertEquals(Boolean.FALSE, attrs.sensitive());
        Assert.assertEquals(Boolean.FALSE, attrs.alwaysSensitive());
        Assert.assertEquals(Boolean.FALSE, attrs.neverExtractable());

        // one-way changes (PKCS#11): CKA_SENSITIVE FALSE -> TRUE and CKA_EXTRACTABLE
        // TRUE -> FALSE are allowed, but not back.
        token.setAttributeValues(keyId.getHandle(),
            new Template().sensitive(true).extractable(false));
        attrs = token.getAttrValues(keyId.getHandle(),
            new AttributeTypes().sensitive().extractable().alwaysSensitive());
        Assert.assertEquals(Boolean.TRUE, attrs.sensitive());
        Assert.assertEquals(Boolean.FALSE, attrs.extractable());
        // the key was not sensitive before
        Assert.assertEquals(Boolean.FALSE, attrs.alwaysSensitive());
        Assert.assertThrows(PKCS11Exception.class, () -> token.setAttributeValues(
            keyId.getHandle(), new Template().sensitive(false)));
        Assert.assertThrows(PKCS11Exception.class, () -> token.setAttributeValues(
            keyId.getHandle(), new Template().extractable(true)));
      } finally {
        token.destroyKey(keyId);
      }
    }

    /** The token information. */
    @Test
    public void testTokenInfo() throws Exception {
      PKCS11Token token = getToken();
      Assert.assertFalse(token.getMechanisms().isEmpty());
      Assert.assertFalse(token.isReadOnly());
      Assert.assertNotNull(token.getToken());
      Assert.assertNotNull(token.getModuleInfo());
      Assert.assertFalse(token.toString().isEmpty());
      Assert.assertEquals(token.getToken().getTokenID(), token.getTokenId());
      Assert.assertEquals(12, token.prepareGcmIv().length);
      token.setTimeOutWaitNewSession(5000);
    }

    private static boolean verify(String alg, PublicKey pk, byte[] sig) throws Exception {
      Signature verifier = Signature.getInstance(alg);
      verifier.initVerify(pk);
      verifier.update(DATA);
      return verifier.verify(sig);
    }

    private static String randomHex() {
      return org.xipki.codec.Hex.encode(randomBytes(4));
    }
  }

}
