// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.crypto.core.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.c509.id.ConstSignatureAlgorithm;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.RSASSAPSSParams;
import org.xipki.codec.x509.id.AlgorithmOIDs;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeyInfoUtil;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.SignAlgoMode;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.NoSuchAlgorithmException;
import java.security.Signature;
import java.util.EnumMap;
import java.util.Map;

/**
 * SignAlgo test: the lookup by name, OID, AlgorithmIdentifier and C509 code, the selection by
 * key, and signing with every signature algorithm.
 *
 * @author Lijun Liao (xipki)
 */
public class SignAlgoTest {

  private static final Map<KeySpec, KeyPair> KEY_PAIRS = new EnumMap<>(KeySpec.class);

  private static synchronized KeyPair keyPair(KeySpec keySpec) throws Exception {
    KeyPair kp = KEY_PAIRS.get(keySpec);
    if (kp == null) {
      kp = KeyInfoUtil.generateKeyPair(keySpec);
      KEY_PAIRS.put(keySpec, kp);
    }
    return kp;
  }

  @Test
  public void testLookup() throws Exception {
    for (SignAlgo algo : SignAlgo.values()) {
      String desc = algo.name();

      // by the enum name, with '_' or '-'
      Assert.assertEquals(desc, algo, SignAlgo.ofName(algo.name()));
      Assert.assertEquals(desc, algo, SignAlgo.ofName(algo.name().replace('_', '-')));
      Assert.assertEquals(desc, algo, SignAlgo.ofName(algo.name().toLowerCase()));

      // by the JCE name: the GMAC algorithms share the name AES-GMAC.
      if (!algo.isGmac()) {
        Assert.assertEquals(desc, algo, SignAlgo.ofName(algo.jceName()));
      }

      // by the OID: the RSASSA-PSS algorithms share one OID.
      if (!AlgorithmOIDs.id_RSASSA_PSS.equals(algo.oid())) {
        Assert.assertEquals(desc, algo, SignAlgo.ofName(algo.oid().getId()));
      }

      // by the AlgorithmIdentifier, also after encoding and decoding
      AlgorithmIdentifier algId = algo.algorithmIdentifier();
      Assert.assertEquals(desc, algo.oid(), algId.getAlgorithm());
      Assert.assertEquals(desc, algo, SignAlgo.ofAlgorithmIdentifier(algId));
      Assert.assertEquals(desc, algo, SignAlgo.ofAlgorithmIdentifier(
          AlgorithmIdentifier.fromEncoded(algId.getEncoded())));

      // by the C509 code
      Integer c509 = algo.c509AlgorithmIdentifier();
      if (c509 != null) {
        Assert.assertEquals(desc, algo, SignAlgo.ofC509AlgorithmIdentifier(c509));
        // the C509 table maps the code to an X.509 AlgorithmIdentifier of the same algorithm,
        // except the private algorithms (dhPop, KEM-HMAC), which have no X.509 counterpart there.
        AlgorithmIdentifier c509X509AlgId = ConstSignatureAlgorithm.getX509AlgorithmIdentifier(c509);
        if (c509 < ConstSignatureAlgorithm.SIG_dhPop_x25519) {
          Assert.assertNotNull(desc, c509X509AlgId);
          Assert.assertEquals(desc, algo, SignAlgo.ofAlgorithmIdentifier(c509X509AlgId));
        }
      }

      // the composite suite maps back to the algorithm
      if (algo.compositeSigAlgoSuite() != null) {
        Assert.assertTrue(desc, algo.isCompositeMLDSA());
        Assert.assertEquals(desc, algo, SignAlgo.getSignAlgo(algo.compositeSigAlgoSuite()));
      } else {
        Assert.assertFalse(desc, algo.isCompositeMLDSA());
      }
    }

    // the inverse JCE names, and RSAPSS as alias of RSAANDMGF1
    Assert.assertEquals(SignAlgo.RSA_SHA256, SignAlgo.ofName("RSAWITHSHA256"));
    Assert.assertEquals(SignAlgo.RSAPSS_SHA256, SignAlgo.ofName("SHA256WITHRSAPSS"));
    Assert.assertEquals(SignAlgo.ECDSA_SHA3_256, SignAlgo.ofName("ECDSAWITHSHA3-256"));
    Assert.assertEquals(SignAlgo.ECDSA_SHA3_256, SignAlgo.ofName("sha3256withecdsa"));

    Assert.assertThrows(NoSuchAlgorithmException.class, () -> SignAlgo.ofName("unknown"));
    // the JCE name shared by the GMAC algorithms is ambiguous
    for (String name : new String[] {"AES-GMAC", "AESGMAC", "aes-gmac"}) {
      Assert.assertThrows(name, NoSuchAlgorithmException.class, () -> SignAlgo.ofName(name));
    }
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.ofC509AlgorithmIdentifier(-12345));
    Assert.assertNull(SignAlgo.ofAlgorithmIdentifier(new AlgorithmIdentifier(new Asn1Oid("1.2.3.4"))));
  }

  @Test
  public void testCategories() {
    for (SignAlgo algo : SignAlgo.values()) {
      String desc = algo.name();
      int families = 0;
      families += algo.isRSASigAlgo() ? 1 : 0;
      families += algo.isECDSASigAlgo() ? 1 : 0;
      families += algo.isSM2SigAlgo() ? 1 : 0;
      families += algo.isMac() ? 1 : 0;
      families += algo.isCompositeMLDSA() ? 1 : 0;
      Assert.assertTrue(desc, families <= 1);

      Assert.assertEquals(desc, algo.isRSASigAlgo(),
          algo.isRSAPkcs1SigAlgo() || algo.isRSAPSSSigAlgo());
      Assert.assertFalse(desc, algo.isRSAPkcs1SigAlgo() && algo.isRSAPSSSigAlgo());
      if (algo.isRSAPSSMGF1SigAlgo()) {
        Assert.assertTrue(desc, algo.isRSAPSSSigAlgo());
        Assert.assertEquals(desc, AlgorithmOIDs.id_RSASSA_PSS, algo.oid());
      }
      Assert.assertEquals(desc, algo.isMac(), algo.isHmac() || algo.isGmac());
      Assert.assertEquals(desc, algo.name().startsWith("HMAC_"), algo.isHmac());
      Assert.assertEquals(desc, algo.name().startsWith("GMAC_"), algo.isGmac());
      Assert.assertEquals(desc, algo.name().startsWith("ECDSA_"), algo.isECDSASigAlgo());
    }
  }

  @Test
  public void testHashAlgo() throws Exception {
    for (SignAlgo algo : SignAlgo.values()) {
      if (algo.hashAlgo() != null) {
        Assert.assertEquals(algo.name(), algo.hashAlgo(),
            SignAlgo.getHashAlgo(algo.algorithmIdentifier()));
      }
    }
    Assert.assertEquals(HashAlgo.SHA512,
        SignAlgo.getHashAlgo(SignAlgo.ED25519.algorithmIdentifier()));
    Assert.assertEquals(HashAlgo.SHAKE256,
        SignAlgo.getHashAlgo(SignAlgo.ED448.algorithmIdentifier()));
    Assert.assertEquals(HashAlgo.SHAKE256,
        SignAlgo.getHashAlgo(SignAlgo.MLDSA65.algorithmIdentifier()));
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.getHashAlgo(SignAlgo.MLDSA44_ED25519.algorithmIdentifier()));
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.getHashAlgo(new AlgorithmIdentifier(new Asn1Oid("1.2.3.4"))));
  }

  @Test
  public void testInvalidAlgorithmIdentifiers() throws Exception {
    AlgorithmIdentifier sha256 = HashAlgo.SHA256.algIdWithNullParams();
    AlgorithmIdentifier sha384 = HashAlgo.SHA384.algIdWithNullParams();
    AlgorithmIdentifier mgf1Sha256 = AlgorithmIdentifier.build(AlgorithmOIDs.id_mgf1, sha256);
    Asn1Integer salt32 = new Asn1Integer(32);

    // the reference: valid
    Assert.assertEquals(SignAlgo.RSAPSS_SHA256, pss(sha256, mgf1Sha256, salt32, Asn1Integer.ONE));

    // MGF is not MGF1
    Assert.assertThrows(NoSuchAlgorithmException.class, () -> pss(sha256,
        AlgorithmIdentifier.build(new Asn1Oid("1.2.3.4"), sha256), salt32, Asn1Integer.ONE));
    // different hash algorithms
    Assert.assertThrows(NoSuchAlgorithmException.class, () -> pss(sha384,
        mgf1Sha256, new Asn1Integer(48), Asn1Integer.ONE));
    // salt length != hash length
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> pss(sha256, mgf1Sha256, new Asn1Integer(20), Asn1Integer.ONE));

    // absent parameters: NoSuchAlgorithmException, not NullPointerException
    Assert.assertThrows(NoSuchAlgorithmException.class, () -> SignAlgo.ofAlgorithmIdentifier(
        new AlgorithmIdentifier(AlgorithmOIDs.id_RSASSA_PSS)));
    Assert.assertThrows(NoSuchAlgorithmException.class, () -> pss(sha256,
        new AlgorithmIdentifier(AlgorithmOIDs.id_mgf1), salt32, Asn1Integer.ONE));
    // trailer field other than 1 (0xBC), also beyond int
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> pss(sha256, mgf1Sha256, salt32, new Asn1Integer(2)));
    Asn1Integer huge = new Asn1Integer(BigInteger.ONE.shiftLeft(70));
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> pss(sha256, mgf1Sha256, salt32, huge));
    // salt length beyond int
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> pss(sha256, mgf1Sha256, huge, Asn1Integer.ONE));

    // parameters other than NULL for PKCS#1 v1.5
    Assert.assertThrows(NoSuchAlgorithmException.class, () -> SignAlgo.ofAlgorithmIdentifier(
        AlgorithmIdentifier.build(SignAlgo.RSA_SHA256.oid(), new Asn1Integer(1))));
    // absent parameters are accepted in place of NULL
    Assert.assertEquals(SignAlgo.RSA_SHA256, SignAlgo.ofAlgorithmIdentifier(
        new AlgorithmIdentifier(SignAlgo.RSA_SHA256.oid())));
  }

  private static SignAlgo pss(AlgorithmIdentifier hash, AlgorithmIdentifier mgf,
                              Asn1Integer saltLen, Asn1Integer trailerField)
      throws NoSuchAlgorithmException {
    RSASSAPSSParams params = new RSASSAPSSParams(hash, mgf, saltLen, trailerField);
    return SignAlgo.ofAlgorithmIdentifier(
        AlgorithmIdentifier.build(AlgorithmOIDs.id_RSASSA_PSS, params));
  }

  @Test
  public void testSelectionByKey() throws Exception {
    KeyPair rsa = keyPair(KeySpec.RSA2048);
    Assert.assertEquals(SignAlgo.RSA_SHA256, SignAlgo.ofKey(rsa.getPublic()));
    Assert.assertEquals(SignAlgo.RSA_SHA256, SignAlgo.ofKey(rsa.getPrivate()));
    Assert.assertEquals(SignAlgo.RSAPSS_SHA256,
        SignAlgo.getInstance(rsa.getPublic(), null, SignAlgoMode.RSAPSS, null));
    Assert.assertEquals(SignAlgo.RSAPSS_SHA3_512,
        SignAlgo.getInstance(rsa.getPublic(), null, SignAlgoMode.RSAPSS, HashAlgo.SHA3_512));
    Assert.assertEquals(SignAlgo.RSA_SHA3_512,
        SignAlgo.getInstance(rsa.getPublic(), null, SignAlgoMode.RSAPKCS1, HashAlgo.SHA3_512));
    Assert.assertEquals(SignAlgo.RSAPSS_SHAKE256,
        SignAlgo.getInstance(rsa.getPublic(), null, null, HashAlgo.SHAKE256));
    // an explicit algorithm overrides mode and hash algorithm
    Assert.assertEquals(SignAlgo.RSAPSS_SHA512,
        SignAlgo.getInstance(rsa.getPublic(), SignAlgo.RSAPSS_SHA512, SignAlgoMode.RSAPKCS1,
            HashAlgo.SHA1));
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.getInstance(rsa.getPublic(), SignAlgo.ECDSA_SHA256, null, null));
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.getInstance(rsa.getPublic(), null, null, HashAlgo.SM3));

    // EC: the hash algorithm follows the curve size
    Object[][] ecCases = {
        {KeySpec.P256, SignAlgo.ECDSA_SHA256}, {KeySpec.P384, SignAlgo.ECDSA_SHA384},
        {KeySpec.P521, SignAlgo.ECDSA_SHA512},
        {KeySpec.ED25519, SignAlgo.ED25519}, {KeySpec.ED448, SignAlgo.ED448}};
    // SM2 is not supported by the JDK backend used in this test (but by the OpenSSL backend).
    for (Object[] c : ecCases) {
      KeyPair kp = keyPair((KeySpec) c[0]);
      Assert.assertEquals(c[0].toString(), c[1], SignAlgo.ofKey(kp.getPublic()));
      Assert.assertEquals(c[0].toString(), c[1], SignAlgo.ofKey(kp.getPrivate()));
      Assert.assertEquals(c[0].toString(), c[1],
          SignAlgo.getInstance(kp.getPublic(), (SignAlgo) c[1], null, null));
    }
    KeyPair p256 = keyPair(KeySpec.P256);
    Assert.assertEquals(SignAlgo.ECDSA_SHA256,
        SignAlgo.getInstance(p256.getPublic(), null, null, HashAlgo.SHA256));
    // intended policy: the hash algorithm of ECDSA is determined by the curve.
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.getInstance(p256.getPublic(), SignAlgo.ECDSA_SHA384, null, null));
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.getInstance(p256.getPublic(), null, null, HashAlgo.SHA384));
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.getInstance(keyPair(KeySpec.P384).getPublic(), SignAlgo.ECDSA_SHA256,
            null, null));
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.getInstance(p256.getPublic(), SignAlgo.ED25519, null, null));
    KeyPair ed25519 = keyPair(KeySpec.ED25519);
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.getInstance(ed25519.getPublic(), null, null, HashAlgo.SHA512));

    // ML-DSA
    for (SignAlgo algo : new SignAlgo[] {SignAlgo.MLDSA44, SignAlgo.MLDSA65, SignAlgo.MLDSA87}) {
      KeyPair kp = keyPair(KeySpec.valueOf(algo.name()));
      Assert.assertEquals(algo, SignAlgo.ofKey(kp.getPublic()));
      Assert.assertEquals(algo, SignAlgo.ofKey(kp.getPrivate()));
      Assert.assertThrows(NoSuchAlgorithmException.class,
          () -> SignAlgo.getInstance(kp.getPublic(), null, null, HashAlgo.SHA256));
    }
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.getInstance(keyPair(KeySpec.MLDSA44).getPublic(), SignAlgo.MLDSA65,
            null, null));
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.checkMLDSASignAlgo(null, null, "ML-DSA-99"));

    // composite ML-DSA
    KeyPair composite = keyPair(KeySpec.MLDSA44_ED25519);
    Assert.assertEquals(SignAlgo.MLDSA44_ED25519, SignAlgo.ofKey(composite.getPublic()));
    Assert.assertEquals(SignAlgo.MLDSA44_ED25519, SignAlgo.ofKey(composite.getPrivate()));
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.getInstance(composite.getPublic(), SignAlgo.MLDSA65_ED25519, null, null));
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.getInstance(composite.getPublic(), null, null, HashAlgo.SHA256));

    // KEM keys have no signature algorithm
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> SignAlgo.ofKey(keyPair(KeySpec.MLKEM768).getPublic()));
  }

  @Test
  public void testDefaultRsaHashAlgo() throws Exception {
    // SHA-256 for all key sizes, as in getDefaultSignAlgo().
    for (int keySize : new int[] {1024, 2048, 3072, 4096, 8192}) {
      Assert.assertEquals("keySize " + keySize, SignAlgo.RSA_SHA256,
          SignAlgo.checkRSASignAlgo(null, SignAlgoMode.RSAPKCS1, null, keySize));
      Assert.assertEquals("keySize " + keySize, SignAlgo.RSAPSS_SHA256,
          SignAlgo.checkRSASignAlgo(null, SignAlgoMode.RSAPSS, null, keySize));
    }
    for (KeySpec keySpec : new KeySpec[] {KeySpec.RSA2048, KeySpec.RSA3072, KeySpec.RSA4096}) {
      // ofKey() and getDefaultSignAlgo() agree
      Assert.assertEquals(keySpec.name(), SignAlgo.getDefaultSignAlgo(keySpec, null),
          SignAlgo.ofKey(keyPair(keySpec).getPublic()));
    }
  }

  @Test
  public void testUniqueCodes() {
    // the code identifies the algorithm, e.g. in the OCSP response cache.
    Map<Byte, SignAlgo> codes = new java.util.HashMap<>();
    for (SignAlgo algo : SignAlgo.values()) {
      SignAlgo prev = codes.put(algo.code(), algo);
      Assert.assertNull("code " + algo.code() + " of " + algo + " is also used by " + prev, prev);
    }
  }

  @Test
  public void testDefaultSignAlgo() {
    for (KeySpec keySpec : KeySpec.values()) {
      SignAlgo algo = SignAlgo.getDefaultSignAlgo(keySpec, SignAlgoMode.RSAPKCS1);
      Assert.assertNotNull(keySpec.name(), algo);
      if (keySpec.isRSA()) {
        Assert.assertEquals(SignAlgo.RSA_SHA256, algo);
        Assert.assertEquals(SignAlgo.RSAPSS_SHA256,
            SignAlgo.getDefaultSignAlgo(keySpec, SignAlgoMode.RSAPSS));
        // without mode: PKCS#1 v1.5, the same as SignAlgo.ofKey()
        Assert.assertEquals(SignAlgo.RSA_SHA256, SignAlgo.getDefaultSignAlgo(keySpec, null));
      } else if (keySpec.isCompositeMLDSA()) {
        Assert.assertEquals(keySpec.name(), keySpec.name(), algo.name());
      } else if (keySpec.isMlkem() || keySpec.isCompositeMLKEM()) {
        Assert.assertEquals(keySpec.name(), SignAlgo.KEM_HMAC_SHA256, algo);
      }
    }
  }

  @Test
  public void testSignAndVerify() throws Exception {
    byte[] data = "data to be signed".getBytes(StandardCharsets.UTF_8);
    for (SignAlgo algo : SignAlgo.values()) {
      KeySpec keySpec = keySpecFor(algo);
      if (keySpec == null) {
        continue;
      }

      String desc = algo + " with " + keySpec;
      KeyPair kp = keyPair(keySpec);

      Signature signer = algo.newSignature();
      signer.initSign(kp.getPrivate());
      signer.update(data);
      byte[] sig = signer.sign();

      Signature verifier = algo.newSignature();
      verifier.initVerify(kp.getPublic());
      verifier.update(data);
      Assert.assertTrue(desc, verifier.verify(sig));

      // modified data
      verifier.initVerify(kp.getPublic());
      verifier.update(data, 1, data.length - 1);
      Assert.assertFalse(desc, verifier.verify(sig));
    }
  }

  private static KeySpec keySpecFor(SignAlgo algo) {
    if (algo.isRSASigAlgo()) {
      return KeySpec.RSA2048;
    } else if (algo.isECDSASigAlgo()) {
      return KeySpec.P256;
    } else if (algo == SignAlgo.ED25519 || algo == SignAlgo.ED448
        || algo == SignAlgo.MLDSA44 || algo == SignAlgo.MLDSA65 || algo == SignAlgo.MLDSA87) {
      return KeySpec.valueOf(algo.name());
    } else {
      // SM2: not supported by the JDK backend used in this test.
      // MAC, DHPOP and KEM: no signature with a key pair. Composite ML-DSA: no JCA Signature,
      // the composite signature is computed outside of crypto-core.
      return null;
    }
  }

  @Test
  public void testRsaPssParameters() throws Exception {
    // the salt length equals the hash length, and MGF1 uses the same hash algorithm.
    for (SignAlgo algo : SignAlgo.values()) {
      if (!algo.isRSAPSSMGF1SigAlgo()) {
        continue;
      }
      RSASSAPSSParams params = RSASSAPSSParams.fromAsn1(
          algo.algorithmIdentifier().getParameters().asSequence());
      Assert.assertEquals(algo.name(), algo.hashAlgo().algIdWithNullParams(),
          params.getHashAlgorithm());
      Assert.assertEquals(algo.name(), AlgorithmOIDs.id_mgf1,
          params.getMaskGenAlgorithm().getAlgorithm());
      Assert.assertEquals(algo.name(), BigInteger.valueOf(algo.hashAlgo().length()),
          params.getSaltLength().getValue());
    }
  }

}
