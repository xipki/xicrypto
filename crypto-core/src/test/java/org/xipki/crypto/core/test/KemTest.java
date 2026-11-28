// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.crypto.core.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.c509.C509BytesSubjectPublicKey;
import org.xipki.codec.c509.C509SubjectPublicKey;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.core.KemEncapKey;
import org.xipki.crypto.core.KemEncapsulation;
import org.xipki.crypto.core.KemUtil;
import org.xipki.crypto.core.KeyInfoUtil;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SecretKeyWithAlias;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.crypto.core.composite.CompositeKemSuite;

import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * KEM test: ML-KEM and composite ML-KEM, encapsulation of a secret and its decryption.
 *
 * @author Lijun Liao (xipki)
 */
public class KemTest {

  private static final SecureRandom RND = new SecureRandom();

  private static final KeySpec[] MLKEM = {KeySpec.MLKEM512, KeySpec.MLKEM768, KeySpec.MLKEM1024};

  @Test
  public void testMlkem() throws Exception {
    for (KeySpec keySpec : MLKEM) {
      KeyPair kp = KeyInfoUtil.generateKeyPair(keySpec);
      SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.fromPublicKey(kp.getPublic());
      byte[] secret = randomBytes(32);

      // X.509 public key
      KemEncapsulation encap = KemUtil.kemEncryptSecret(spki, secret);
      Assert.assertEquals(keySpec.name(), KemEncapsulation.ALG_KMAC_MLKEM_HMAC, encap.alg());
      Assert.assertArrayEquals(keySpec.name(), secret,
          KemUtil.mlkemDecryptSecret(kp.getPrivate(), encap));

      // C509 public key
      C509BytesSubjectPublicKey c509Pk = (C509BytesSubjectPublicKey)
          C509SubjectPublicKey.fromSubjectPublicKeyInfo(spki);
      KemEncapsulation c509Encap = KemUtil.kemEncryptSecret(c509Pk, secret);
      Assert.assertArrayEquals(keySpec.name(), secret,
          KemUtil.mlkemDecryptSecret(kp.getPrivate(), c509Encap));

      // each encapsulation is fresh
      Assert.assertFalse(keySpec.name(), Arrays.equals(encap.encapKey(), c509Encap.encapKey()));

      assertTamperedRejected(keySpec.name(), kp, null, encap);
    }

    // decryption with another key: the decapsulated key differs, and the AES-GCM tag fails.
    KeyPair kp1 = KeyInfoUtil.generateKeyPair(KeySpec.MLKEM768);
    KeyPair kp2 = KeyInfoUtil.generateKeyPair(KeySpec.MLKEM768);
    KemEncapsulation encap = KemUtil.kemEncryptSecret(
        SubjectPublicKeyInfo.fromPublicKey(kp1.getPublic()), randomBytes(32));
    Assert.assertThrows(XiSecurityException.class,
        () -> KemUtil.mlkemDecryptSecret(kp2.getPrivate(), encap));
  }

  @Test
  public void testCompositeMlkem() throws Exception {
    for (CompositeKemSuite suite : CompositeKemSuite.values()) {
      String desc = suite.name();
      KeyPair kp = KeyInfoUtil.generateKeyPair(suite.keySpec());
      SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.fromPublicKey(kp.getPublic());
      byte[] pkData = spki.subjectPublicKey();
      byte[] secret = randomBytes(32);

      KemEncapsulation encap = KemUtil.kemEncryptSecret(spki, secret);
      Assert.assertEquals(desc, KemEncapsulation.ALG_KMAC_COMPOSITE_MLKEM_HMAC, encap.alg());
      Assert.assertArrayEquals(desc, secret,
          KemUtil.compositeMlKemDecryptSecret(kp.getPrivate(), pkData, encap));

      // the private key parsed from its encoding, as loaded from a keystore
      Assert.assertArrayEquals(desc, secret, KemUtil.compositeMlKemDecryptSecret(
          KeyInfoUtil.getPrivateKey(
              org.xipki.codec.x509.PrivateKeyInfo.fromPrivateKey(kp.getPrivate())),
          pkData, encap));

      // C509 public key
      if (suite.c509AlgId() != null) {
        C509BytesSubjectPublicKey c509Pk = (C509BytesSubjectPublicKey)
            C509SubjectPublicKey.fromSubjectPublicKeyInfo(spki);
        Assert.assertEquals(desc, suite.c509AlgId().intValue(), c509Pk.algorithm());
        KemEncapsulation c509Encap = KemUtil.kemEncryptSecret(c509Pk, secret);
        Assert.assertArrayEquals(desc, secret,
            KemUtil.compositeMlKemDecryptSecret(kp.getPrivate(), pkData, c509Encap));
      }

      assertTamperedRejected(desc, kp, pkData, encap);
    }
  }

  @Test
  public void testKemEncapKey() throws Exception {
    KeyPair kp = KeyInfoUtil.generateKeyPair(KeySpec.MLKEM768);
    SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.fromPublicKey(kp.getPublic());
    byte[] master = randomBytes(32);
    SecretKeyWithAlias masterKey = new SecretKeyWithAlias("master-1",
        new SecretKeySpec(master, "HMAC"));

    KemEncapKey encapKey = KemUtil.generateKemEncapKey(spki, masterKey);
    Assert.assertEquals("master-1", encapKey.id());

    // the encapsulated MAC key is derived from the master key and the public key
    byte[] expectedMacKey = KemUtil.hmacDerive(master, 32,
        "XIPKI-KEM".getBytes(StandardCharsets.US_ASCII), spki.subjectPublicKey());
    Assert.assertArrayEquals(expectedMacKey,
        KemUtil.mlkemDecryptSecret(kp.getPrivate(), encapKey.encapulation()));
    // deterministic derivation, fresh encapsulation
    KemEncapKey encapKey2 = KemUtil.generateKemEncapKey(spki, masterKey);
    Assert.assertArrayEquals(expectedMacKey,
        KemUtil.mlkemDecryptSecret(kp.getPrivate(), encapKey2.encapulation()));
    Assert.assertFalse(Arrays.equals(encapKey.encapulation().encapKey(),
        encapKey2.encapulation().encapKey()));

    // the C509 variant derives the same MAC key
    C509BytesSubjectPublicKey c509Pk = (C509BytesSubjectPublicKey)
        C509SubjectPublicKey.fromSubjectPublicKeyInfo(spki);
    KemEncapKey c509EncapKey = KemUtil.generateKemEncapKey(c509Pk, masterKey);
    Assert.assertArrayEquals(expectedMacKey,
        KemUtil.mlkemDecryptSecret(kp.getPrivate(), c509EncapKey.encapulation()));

    // encoding and decoding
    KemEncapKey decoded = KemEncapKey.decode(encapKey.getEncoded());
    Assert.assertEquals(encapKey.id(), decoded.id());
    Assert.assertEquals(encapKey.encapulation().alg(), decoded.encapulation().alg());
    Assert.assertArrayEquals(encapKey.encapulation().encapKey(),
        decoded.encapulation().encapKey());
    Assert.assertArrayEquals(encapKey.encapulation().encryptedSecret(),
        decoded.encapulation().encryptedSecret());
    Assert.assertArrayEquals(encapKey.getEncoded(), decoded.getEncoded());
    Assert.assertArrayEquals(expectedMacKey,
        KemUtil.mlkemDecryptSecret(kp.getPrivate(), decoded.encapulation()));

    // truncated and with trailing bytes
    byte[] encoded = encapKey.getEncoded();
    for (int len : new int[] {0, 1, 2, 5, encoded.length - 1}) {
      byte[] truncated = Arrays.copyOf(encoded, len);
      Assert.assertThrows("length " + len, CodecException.class,
          () -> KemEncapKey.decode(truncated));
    }
    byte[] trailing = Arrays.copyOf(encoded, encoded.length + 1);
    Assert.assertThrows(CodecException.class, () -> KemEncapKey.decode(trailing));

    // the id is encoded in US-ASCII
    KemEncapsulation encap = encapKey.encapulation();
    Assert.assertThrows(IllegalArgumentException.class,
        () -> new KemEncapKey("schl\u00fcssel", encap));
    Assert.assertEquals("", KemEncapKey.decode(new KemEncapKey("", encap).getEncoded()).id());
  }

  @Test
  public void testInvalidKeys() throws Exception {
    // neither an ML-KEM nor a composite ML-KEM key
    KeyPair ec = KeyInfoUtil.generateKeyPair(KeySpec.P256);
    SubjectPublicKeyInfo ecSpki = SubjectPublicKeyInfo.fromPublicKey(ec.getPublic());
    Assert.assertThrows(IllegalArgumentException.class,
        () -> KemUtil.kemEncryptSecret(ecSpki, new byte[32]));
    KemEncapsulation dummy = new KemEncapsulation(
        KemEncapsulation.ALG_KMAC_MLKEM_HMAC, new byte[16], new byte[16]);
    Assert.assertThrows(IllegalArgumentException.class,
        () -> KemUtil.mlkemDecryptSecret(ec.getPrivate(), dummy));
    Assert.assertThrows(IllegalArgumentException.class,
        () -> KemUtil.compositeMlKemDecryptSecret(ec.getPrivate(), new byte[0], dummy));
    Assert.assertThrows(IllegalArgumentException.class,
        () -> KemUtil.getMlkemVariant(KeySpec.P256));

    // the sizes are limited to 2 bytes
    Assert.assertThrows(IllegalArgumentException.class, () -> new KemEncapsulation(
        KemEncapsulation.ALG_KMAC_MLKEM_HMAC, new byte[0x10000], new byte[1]));
  }

  private static void assertTamperedRejected(
      String desc, KeyPair kp, byte[] compositePkData, KemEncapsulation encap) {
    byte[] secret = encap.encryptedSecret().clone();
    secret[0] ^= 1;
    KemEncapsulation tamperedSecret = new KemEncapsulation(encap.alg(), encap.encapKey(), secret);

    byte[] encapKey = encap.encapKey().clone();
    encapKey[0] ^= 1;
    KemEncapsulation tamperedEncap = new KemEncapsulation(
        encap.alg(), encapKey, encap.encryptedSecret());

    for (KemEncapsulation tampered : new KemEncapsulation[] {tamperedSecret, tamperedEncap}) {
      Assert.assertThrows(desc, XiSecurityException.class, () -> {
        if (compositePkData == null) {
          KemUtil.mlkemDecryptSecret(kp.getPrivate(), tampered);
        } else {
          KemUtil.compositeMlKemDecryptSecret(kp.getPrivate(), compositePkData, tampered);
        }
      });
    }
  }

  private static byte[] randomBytes(int len) {
    byte[] bytes = new byte[len];
    RND.nextBytes(bytes);
    return bytes;
  }

}
