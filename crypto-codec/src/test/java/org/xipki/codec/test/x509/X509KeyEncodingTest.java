// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.codec.test.x509;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERUTF8String;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.codec.Hex;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1Set;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.CCMParameters;
import org.xipki.codec.x509.ECParameters;
import org.xipki.codec.x509.ECPrivateKey;
import org.xipki.codec.x509.GCMParameters;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.codec.x509.RSAPrivateKey;
import org.xipki.codec.x509.SubjectPublicKeyInfo;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;

/**
 * Tests SubjectPublicKeyInfo, PrivateKeyInfo, RSAPrivateKey and GCMParameters, compared with
 * the encodings of the JDK and BouncyCastle.
 *
 * @author Lijun Liao (xipki)
 */
public class X509KeyEncodingTest {

  /** key type for the KeyFactory, and the key pair. */
  private static final List<String> types = new ArrayList<>();

  private static final List<KeyPair> keyPairs = new ArrayList<>();

  private static RSAPrivateCrtKey rsaKey;

  @BeforeClass
  public static void generateKeys() throws Exception {
    KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
    rsaGen.initialize(2048);
    add("RSA", rsaGen.generateKeyPair());
    rsaKey = (RSAPrivateCrtKey) keyPairs.get(0).getPrivate();

    for (String curve : new String[] {"secp256r1", "secp384r1", "secp521r1"}) {
      KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
      ecGen.initialize(new ECGenParameterSpec(curve));
      add("EC", ecGen.generateKeyPair());
    }

    for (String alg : new String[] {"Ed25519", "Ed448", "X25519", "X448",
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}) {
      String factoryType = alg.startsWith("ML-") ? alg.substring(0, 6) : alg;
      add(factoryType, KeyPairGenerator.getInstance(alg).generateKeyPair());
    }
  }

  private static void add(String type, KeyPair kp) {
    types.add(type);
    keyPairs.add(kp);
  }

  @Test
  public void testSubjectPublicKeyInfo() throws Exception {
    for (int i = 0; i < keyPairs.size(); i++) {
      String desc = types.get(i) + " " + keyPairs.get(i).getPublic().getAlgorithm();
      byte[] jdkEncoded = keyPairs.get(i).getPublic().getEncoded();

      SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.fromPublicKey(keyPairs.get(i).getPublic());
      Assert.assertArrayEquals(desc, jdkEncoded, spki.getEncoded());
      Assert.assertEquals(desc, spki.getAlgorithm(),
          SubjectPublicKeyInfo.algorithmFromPublicKey(keyPairs.get(i).getPublic()));
      Assert.assertEquals(desc, spki.getAlgorithm(),
          SubjectPublicKeyInfo.algorithmFromEncoded(jdkEncoded));

      // rebuilt from its parts
      SubjectPublicKeyInfo rebuilt = new SubjectPublicKeyInfo(
          spki.getAlgorithm(), spki.subjectPublicKey());
      Assert.assertEquals(desc, spki, rebuilt);
      Assert.assertEquals(desc, spki.hashCode(), rebuilt.hashCode());
      Assert.assertArrayEquals(desc, jdkEncoded, rebuilt.getEncoded());

      // accepted by the JDK
      KeyFactory kf = KeyFactory.getInstance(types.get(i));
      Assert.assertEquals(desc, keyPairs.get(i).getPublic(),
          kf.generatePublic(new X509EncodedKeySpec(rebuilt.getEncoded())));
      Assert.assertFalse(desc, spki.toString().isEmpty());
    }

    // a SEQUENCE OF SubjectPublicKeyInfo
    SubjectPublicKeyInfo a = SubjectPublicKeyInfo.fromPublicKey(keyPairs.get(0).getPublic());
    SubjectPublicKeyInfo b = SubjectPublicKeyInfo.fromPublicKey(keyPairs.get(1).getPublic());
    SubjectPublicKeyInfo.Seq1 seq = new SubjectPublicKeyInfo.Seq1(a, b);
    SubjectPublicKeyInfo.Seq1 decodedSeq =
        SubjectPublicKeyInfo.Seq1.fromAsn1(Asn1Sequence.fromEncoded(seq.getEncoded()));
    Assert.assertEquals(List.of(a, b), decodedSeq.getEntries());

    Assert.assertNotEquals(a, b);
    Assert.assertNotEquals(a, "a");
    // wrong number of elements
    Assert.assertThrows(CodecException.class, () -> SubjectPublicKeyInfo.fromEncoded(
        new DERSequence(new ASN1Integer(1)).getEncoded()));
    Assert.assertThrows(CodecException.class, () -> SubjectPublicKeyInfo.algorithmFromEncoded(
        new DERSequence(new ASN1Integer(1)).getEncoded()));
  }

  @Test
  public void testPrivateKeyInfo() throws Exception {
    for (int i = 0; i < keyPairs.size(); i++) {
      String desc = types.get(i) + " " + keyPairs.get(i).getPrivate().getAlgorithm();
      byte[] jdkEncoded = keyPairs.get(i).getPrivate().getEncoded();

      PrivateKeyInfo pki = PrivateKeyInfo.fromPrivateKey(keyPairs.get(i).getPrivate());
      Assert.assertArrayEquals(desc, jdkEncoded, pki.getEncoded());
      Assert.assertEquals(desc, pki.getPrivateKeyAlgorithm(),
          PrivateKeyInfo.algorithmFromPrivateKey(keyPairs.get(i).getPrivate()));
      Assert.assertEquals(desc, pki.getPrivateKeyAlgorithm(),
          PrivateKeyInfo.algorithmFromEncoded(jdkEncoded));
      // the same algorithm as the public key
      Assert.assertEquals(desc, pki.getPrivateKeyAlgorithm(),
          SubjectPublicKeyInfo.algorithmFromPublicKey(keyPairs.get(i).getPublic()));

      // rebuilt from its parts
      PrivateKeyInfo rebuilt = new PrivateKeyInfo(pki.getPrivateKeyAlgorithm(), pki.privateKey());
      Assert.assertArrayEquals(desc, jdkEncoded, rebuilt.getEncoded());
      Assert.assertEquals(desc, pki.getPrivateKeyLength(), pki.privateKey().length);
      Assert.assertArrayEquals(desc, pki.privateKey(), pki.getPrivateKey().getOctets());

      // accepted by the JDK
      KeyFactory kf = KeyFactory.getInstance(types.get(i));
      Assert.assertEquals(desc, keyPairs.get(i).getPrivate(),
          kf.generatePrivate(new PKCS8EncodedKeySpec(rebuilt.getEncoded())));

      // the private key is not printed
      String text = pki.toString();
      Assert.assertFalse(desc, text.contains(Hex.encode(pki.privateKey())));
    }
  }

  @Test
  public void testOneAsymmetricKeyWithPublicKey() throws Exception {
    // PrivateKeyInfo v2 (RFC 5958) with attributes and public key, compared with BouncyCastle.
    byte[] seed = new byte[32];
    for (int i = 0; i < seed.length; i++) {
      seed[i] = (byte) i;
    }
    byte[] publicKey = Hex.decode("ab".repeat(32));
    org.bouncycastle.asn1.x509.AlgorithmIdentifier bcAlgId =
        new org.bouncycastle.asn1.x509.AlgorithmIdentifier(new ASN1ObjectIdentifier("1.3.101.112"));
    DERSet bcAttrs = new DERSet(new DERSequence(new ASN1Encodable[] {
        new ASN1ObjectIdentifier("1.2.840.113549.1.9.9.20"),
        new DERSet(new DERUTF8String("friendly"))}));
    byte[] bcEncoded = new org.bouncycastle.asn1.pkcs.PrivateKeyInfo(
        bcAlgId, new DEROctetString(seed), bcAttrs, publicKey).getEncoded();

    PrivateKeyInfo pki = new PrivateKeyInfo(
        AlgorithmIdentifier.fromEncoded(bcAlgId.getEncoded()), new Asn1OctetString(seed),
        Asn1Set.fromEncoded(bcAttrs.getEncoded()), publicKey);
    Assert.assertArrayEquals(bcEncoded, pki.getEncoded());

    PrivateKeyInfo decoded = PrivateKeyInfo.fromEncoded(bcEncoded);
    Assert.assertEquals(1, decoded.version());
    Assert.assertTrue(decoded.hasPublicKey());
    Assert.assertArrayEquals(publicKey, decoded.publicKey());
    Assert.assertEquals(1, decoded.getAttributes().size());
    Assert.assertEquals(new Asn1OctetString(seed), decoded.parsePrivateKey());
    Assert.assertArrayEquals(bcEncoded, decoded.getEncoded());

    // only the public key, without attributes
    byte[] bcNoAttrs = new org.bouncycastle.asn1.pkcs.PrivateKeyInfo(
        bcAlgId, new DEROctetString(seed), null, publicKey).getEncoded();
    PrivateKeyInfo noAttrs = PrivateKeyInfo.fromEncoded(bcNoAttrs);
    Assert.assertNull(noAttrs.getAttributes());
    Assert.assertArrayEquals(publicKey, noAttrs.publicKey());
    Assert.assertArrayEquals(bcNoAttrs, noAttrs.getEncoded());

    // only the attributes: version 0
    PrivateKeyInfo attrsOnly = new PrivateKeyInfo(
        AlgorithmIdentifier.fromEncoded(bcAlgId.getEncoded()), new Asn1OctetString(seed),
        Asn1Set.fromEncoded(bcAttrs.getEncoded()));
    Assert.assertEquals(0, attrsOnly.version());
    Assert.assertFalse(attrsOnly.hasPublicKey());
    Assert.assertNull(attrsOnly.parsePublicKey());
    Assert.assertArrayEquals(new org.bouncycastle.asn1.pkcs.PrivateKeyInfo(
        bcAlgId, new DEROctetString(seed), bcAttrs).getEncoded(), attrsOnly.getEncoded());

    // a public key in version 0 is not allowed: v0 + [1]
    byte[] v1Body = new DERSequence(new ASN1Encodable[] {new ASN1Integer(0), bcAlgId,
        new DEROctetString(new DEROctetString(seed)),
        new org.bouncycastle.asn1.DERTaggedObject(false, 1,
            new org.bouncycastle.asn1.DERBitString(publicKey))}).getEncoded();
    Assert.assertThrows(CodecException.class, () -> PrivateKeyInfo.fromEncoded(v1Body));

    // too few elements
    Assert.assertThrows(CodecException.class, () -> PrivateKeyInfo.fromEncoded(
        new DERSequence(new ASN1Encodable[] {new ASN1Integer(0), bcAlgId}).getEncoded()));

    // invalid versions: only v1(0) and v2(1) are defined
    for (BigInteger version : new BigInteger[] {BigInteger.TWO, BigInteger.ONE.shiftLeft(64),
        BigInteger.valueOf(-1)}) {
      byte[] encoded = new DERSequence(new ASN1Encodable[] {new ASN1Integer(version), bcAlgId,
          new DEROctetString(new DEROctetString(seed))}).getEncoded();
      Assert.assertThrows("version " + version, CodecException.class,
          () -> PrivateKeyInfo.fromEncoded(encoded));
    }
  }

  @Test
  public void testRsaPrivateKey() throws Exception {
    PrivateKeyInfo pki = PrivateKeyInfo.fromPrivateKey(rsaKey);
    Asn1Primitive parsed = pki.parsePrivateKey();
    RSAPrivateKey key = RSAPrivateKey.fromAsn1((Asn1Sequence) parsed);

    Assert.assertEquals(0, key.version());
    Assert.assertEquals(rsaKey.getModulus(), key.modulus());
    Assert.assertEquals(rsaKey.getPublicExponent(), key.publicExponent());
    Assert.assertEquals(rsaKey.getPrivateExponent(), key.privateExponent());
    Assert.assertEquals(rsaKey.getPrimeP(), key.prime1());
    Assert.assertEquals(rsaKey.getPrimeQ(), key.prime2());
    Assert.assertEquals(rsaKey.getPrimeExponentP(), key.exponent1());
    Assert.assertEquals(rsaKey.getPrimeExponentQ(), key.exponent2());
    Assert.assertEquals(rsaKey.getCrtCoefficient(), key.coefficient());
    Assert.assertEquals(key.modulus(), key.getModulus().getValue());
    Assert.assertEquals(key.coefficient(), key.getCoefficient().getValue());
    Assert.assertEquals(0, key.getVersion().intValueExact());

    RSAPrivateKey built = new RSAPrivateKey(rsaKey.getModulus(), rsaKey.getPublicExponent(),
        rsaKey.getPrivateExponent(), rsaKey.getPrimeP(), rsaKey.getPrimeQ(),
        rsaKey.getPrimeExponentP(), rsaKey.getPrimeExponentQ(), rsaKey.getCrtCoefficient());
    Assert.assertArrayEquals(pki.privateKey(), built.getEncoded());
    Assert.assertArrayEquals(pki.privateKey(), RSAPrivateKey.fromEncoded(pki.privateKey())
        .getEncoded());

    // the private key material is not printed
    String text = built.toString();
    Assert.assertFalse(text.contains(rsaKey.getPrivateExponent().toString(16)));
    Assert.assertFalse(text.contains(Hex.encode(rsaKey.getPrimeP().toByteArray())));

    // version 1 with otherPrimeInfos
    ASN1Encodable otherPrimeInfos = new DERSequence(new DERSequence(new ASN1Encodable[] {
        new ASN1Integer(7), new ASN1Integer(5), new ASN1Integer(3)}));
    RSAPrivateKey multi = RSAPrivateKey.fromEncoded(rsaSeq(1, 1, otherPrimeInfos));
    Assert.assertEquals(1, multi.version());
    Assert.assertArrayEquals(rsaSeq(1, 1, otherPrimeInfos), multi.getEncoded());
    Assert.assertFalse(multi.toString().isEmpty());

    // otherPrimeInfos with version 0
    Assert.assertThrows(CodecException.class,
        () -> RSAPrivateKey.fromEncoded(rsaSeq(0, 1, otherPrimeInfos)));
    // invalid version
    Assert.assertThrows(CodecException.class, () -> RSAPrivateKey.fromEncoded(rsaSeq(2, 1, null)));
    // negative field
    Assert.assertThrows(CodecException.class, () -> RSAPrivateKey.fromEncoded(rsaSeq(0, -1, null)));
    // too few elements
    Assert.assertThrows(CodecException.class, () -> RSAPrivateKey.fromEncoded(
        new DERSequence(new ASN1Integer(0)).getEncoded()));
  }

  @Test
  public void testCcmParameters() throws Exception {
    byte[] nonce = Hex.decode("000102030405060708090a");
    // RFC 5084: AES-CCM-ICVlen ::= INTEGER (4 | 6 | 8 | 10 | 12 | 14 | 16), DEFAULT 12
    for (int icvLen : new int[] {4, 6, 8, 10, 12, 14, 16}) {
      byte[] expected = (icvLen == 12)
          ? new DERSequence(new DEROctetString(nonce)).getEncoded()
          : new DERSequence(new ASN1Encodable[] {new DEROctetString(nonce),
              new ASN1Integer(icvLen)}).getEncoded();
      CCMParameters params = new CCMParameters(nonce, icvLen);
      Assert.assertArrayEquals("icvLen " + icvLen, expected, params.getEncoded());

      CCMParameters decoded = CCMParameters.fromAsn1(Asn1Sequence.fromEncoded(expected));
      Assert.assertEquals(icvLen, decoded.icvLen());
      Assert.assertEquals(icvLen, decoded.getIcvLen().intValueExact());
      Assert.assertArrayEquals(nonce, decoded.nonce());
      Assert.assertArrayEquals(nonce, decoded.getNonce().getOctets());
      Assert.assertArrayEquals(expected, decoded.getEncoded());
      Assert.assertFalse(decoded.toString().isEmpty());
    }

    for (int icvLen : new int[] {0, 2, 5, 13, 18}) {
      Assert.assertThrows("icvLen " + icvLen, IllegalArgumentException.class,
          () -> new CCMParameters(nonce, icvLen));
    }
    for (long icvLen : new long[] {-1, 0, 5, 13, 18, 1L << 40}) {
      byte[] encoded = new DERSequence(new ASN1Encodable[] {new DEROctetString(nonce),
          new ASN1Integer(icvLen)}).getEncoded();
      Assert.assertThrows("icvLen " + icvLen, CodecException.class,
          () -> CCMParameters.fromAsn1(Asn1Sequence.fromEncoded(encoded)));
    }
    // DER: the DEFAULT value 12 must not be encoded
    byte[] explicitDefault = new DERSequence(new ASN1Encodable[] {new DEROctetString(nonce),
        new ASN1Integer(12)}).getEncoded();
    Assert.assertThrows(CodecException.class,
        () -> CCMParameters.fromAsn1(Asn1Sequence.fromEncoded(explicitDefault)));
    // too many elements
    Assert.assertThrows(CodecException.class, () -> CCMParameters.fromAsn1(
        Asn1Sequence.fromEncoded(new DERSequence(new ASN1Encodable[] {new DEROctetString(nonce),
            new ASN1Integer(8), new ASN1Integer(8)}).getEncoded())));
  }

  @Test
  public void testEcPrivateKey() throws Exception {
    // the EC keys generated in generateKeys(): index 1 to 3
    String[] curveOids = {"1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.35"};
    for (int i = 1; i <= 3; i++) {
      java.security.interfaces.ECPrivateKey jceSk =
          (java.security.interfaces.ECPrivateKey) keyPairs.get(i).getPrivate();
      java.security.interfaces.ECPublicKey jcePk =
          (java.security.interfaces.ECPublicKey) keyPairs.get(i).getPublic();
      int orderBitLength = jceSk.getParams().getOrder().bitLength();
      String desc = "curve " + curveOids[i - 1];

      // from the JCE key: the PKCS#8 encoding wraps the ECPrivateKey
      ECPrivateKey sk = ECPrivateKey.fromPrivateKey(jceSk);
      Assert.assertEquals(desc, 1, sk.version());
      Assert.assertEquals(desc, jceSk.getS(), sk.bnPrivateKey());
      Assert.assertEquals(desc, (orderBitLength + 7) / 8, sk.privateKey().length);
      Assert.assertArrayEquals(desc, PrivateKeyInfo.fromPrivateKey(jceSk).privateKey(),
          sk.getEncoded());

      // with the parameters and the public key, compared with BouncyCastle
      byte[] pkPoint = SubjectPublicKeyInfo.fromPublicKey(jcePk).subjectPublicKey();
      ASN1ObjectIdentifier bcCurve = new ASN1ObjectIdentifier(curveOids[i - 1]);
      byte[] bcEncoded = new org.bouncycastle.asn1.sec.ECPrivateKey(orderBitLength, jceSk.getS(),
          new org.bouncycastle.asn1.DERBitString(pkPoint), bcCurve).getEncoded();
      ECParameters params = ECParameters.ofNamedCurve(new Asn1Oid(curveOids[i - 1]));
      ECPrivateKey full = new ECPrivateKey(orderBitLength, jceSk.getS(), pkPoint, params);
      Assert.assertArrayEquals(desc, bcEncoded, full.getEncoded());

      ECPrivateKey decoded = ECPrivateKey.fromEncoded(bcEncoded);
      Assert.assertEquals(desc, jceSk.getS(), decoded.bnPrivateKey());
      Assert.assertArrayEquals(desc, pkPoint, decoded.publicKey());
      Assert.assertEquals(desc, new Asn1Oid(curveOids[i - 1]),
          decoded.getParameters().getNamedCurve());
      Assert.assertArrayEquals(desc, bcEncoded, decoded.getEncoded());
      // the private key is not printed
      Assert.assertFalse(desc, decoded.toString().contains(Hex.encode(decoded.privateKey())));

      // only the parameters
      byte[] bcParamsOnly = new org.bouncycastle.asn1.sec.ECPrivateKey(orderBitLength,
          jceSk.getS(), bcCurve).getEncoded();
      Assert.assertArrayEquals(desc, bcParamsOnly,
          new ECPrivateKey(orderBitLength, jceSk.getS(), params).getEncoded());
      ECPrivateKey paramsOnly = ECPrivateKey.fromEncoded(bcParamsOnly);
      Assert.assertNull(desc, paramsOnly.publicKey());
      Assert.assertNull(desc, paramsOnly.getPublicKey());
    }

    // a small key is padded to the order length
    ECPrivateKey small = new ECPrivateKey(256, BigInteger.ONE);
    Assert.assertEquals(32, small.privateKey().length);
    Assert.assertEquals(BigInteger.ONE, small.bnPrivateKey());
    Assert.assertNull(small.getParameters());

    // the version is not checked: RFC 5915 defines only ecPrivkeyVer1(1), but keys with other
    // versions (e.g. 0) written by non-compliant producers are accepted, and kept.
    for (int version : new int[] {0, 2}) {
      byte[] encoded = new DERSequence(new ASN1Encodable[] {new ASN1Integer(version),
          new DEROctetString(new byte[] {1})}).getEncoded();
      ECPrivateKey lenient = ECPrivateKey.fromEncoded(encoded);
      Assert.assertEquals(version, lenient.version());
      Assert.assertEquals(BigInteger.ONE, lenient.bnPrivateKey());
      Assert.assertArrayEquals(encoded, lenient.getEncoded());
    }

    // invalid structures
    Assert.assertThrows(CodecException.class, () -> ECPrivateKey.fromEncoded(
        new DERSequence(new ASN1Integer(1)).getEncoded()));
    // unknown trailing element
    Assert.assertThrows(CodecException.class, () -> ECPrivateKey.fromEncoded(
        new DERSequence(new ASN1Encodable[] {new ASN1Integer(1), new DEROctetString(new byte[1]),
            new ASN1Integer(5)}).getEncoded()));
  }

  private static byte[] rsaSeq(int version, int fieldValue, ASN1Encodable otherPrimeInfos)
      throws Exception {
    List<ASN1Encodable> v = new ArrayList<>();
    v.add(new ASN1Integer(version));
    for (int i = 0; i < 8; i++) {
      v.add(new ASN1Integer(fieldValue));
    }
    if (otherPrimeInfos != null) {
      v.add(otherPrimeInfos);
    }
    return new DERSequence(v.toArray(new ASN1Encodable[0])).getEncoded();
  }

  @Test
  public void testGcmParameters() throws Exception {
    byte[] nonce = Hex.decode("000102030405060708090a0b");
    for (int icvLen : new int[] {12, 16}) {
      // RFC 5084: SEQUENCE { aes-nonce OCTET STRING, aes-ICVlen INTEGER DEFAULT 12 }
      byte[] bcEncoded = (icvLen == 12)
          ? new DERSequence(new DEROctetString(nonce)).getEncoded()
          : new DERSequence(new ASN1Encodable[] {new DEROctetString(nonce),
              new ASN1Integer(icvLen)}).getEncoded();
      GCMParameters params = new GCMParameters(nonce, icvLen);
      // DER: the DEFAULT value 12 is omitted
      Assert.assertArrayEquals("icvLen " + icvLen, bcEncoded, params.getEncoded());

      GCMParameters decoded = GCMParameters.fromAsn1(Asn1Sequence.fromEncoded(bcEncoded));
      Assert.assertArrayEquals(nonce, decoded.nonce());
      Assert.assertEquals(icvLen, decoded.icvLen());
      Assert.assertEquals(icvLen, decoded.getIcvLen().intValueExact());
      Assert.assertArrayEquals(nonce, decoded.getNonce().getOctets());
      Assert.assertArrayEquals(bcEncoded, decoded.getEncoded());
      Assert.assertFalse(decoded.toString().isEmpty());
    }

    // RFC 5084: AES-GCM-ICVlen ::= INTEGER (12 | 13 | 14 | 15 | 16)
    for (int icvLen : new int[] {0, 11, 17}) {
      Assert.assertThrows("icvLen " + icvLen, IllegalArgumentException.class,
          () -> new GCMParameters(nonce, icvLen));
      Assert.assertThrows("icvLen " + icvLen, IllegalArgumentException.class,
          () -> new GCMParameters(new org.xipki.codec.asn1.Asn1OctetString(nonce),
              new org.xipki.codec.asn1.Asn1Integer(icvLen)));
    }
    for (long icvLen : new long[] {0, 1, 11, 17, 1L << 40}) {
      byte[] encoded = new DERSequence(new ASN1Encodable[] {new DEROctetString(nonce),
          new ASN1Integer(icvLen)}).getEncoded();
      Assert.assertThrows("icvLen " + icvLen, CodecException.class,
          () -> GCMParameters.fromAsn1(Asn1Sequence.fromEncoded(encoded)));
    }
    // DER: the DEFAULT value 12 must not be encoded
    byte[] explicitDefault = new DERSequence(new ASN1Encodable[] {new DEROctetString(nonce),
        new ASN1Integer(12)}).getEncoded();
    Assert.assertThrows(CodecException.class,
        () -> GCMParameters.fromAsn1(Asn1Sequence.fromEncoded(explicitDefault)));
    // 13 to 16 are accepted
    for (int icvLen = 13; icvLen <= 16; icvLen++) {
      byte[] encoded = new DERSequence(new ASN1Encodable[] {new DEROctetString(nonce),
          new ASN1Integer(icvLen)}).getEncoded();
      Assert.assertEquals(icvLen,
          GCMParameters.fromAsn1(Asn1Sequence.fromEncoded(encoded)).icvLen());
    }
    // too many elements
    Assert.assertThrows(CodecException.class, () -> GCMParameters.fromAsn1(Asn1Sequence.fromEncoded(
        new DERSequence(new ASN1Encodable[] {new DEROctetString(nonce), new ASN1Integer(12),
            new ASN1Integer(1)}).getEncoded())));
    // negative icvLen
    Assert.assertThrows(CodecException.class, () -> GCMParameters.fromAsn1(Asn1Sequence.fromEncoded(
        new DERSequence(new ASN1Encodable[] {new DEROctetString(nonce),
            new ASN1Integer(BigInteger.valueOf(-1))}).getEncoded())));
  }

}
