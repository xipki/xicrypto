// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.codec.test;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.BEROctetString;
import org.bouncycastle.asn1.BERSequence;
import org.bouncycastle.asn1.BERTaggedObject;
import org.bouncycastle.asn1.DERBMPString;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERGeneralizedTime;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTCTime;
import org.bouncycastle.asn1.DERUTF8String;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.codec.Hex;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1Util;
import org.xipki.codec.c509.C509KeyPair;
import org.xipki.codec.c509.C509SubjectPublicKey;
import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.codec.c509.id.ConstPublicKeyAlgorithm;
import org.xipki.codec.cbor.ByteArrayCborDecoder;
import org.xipki.codec.cbor.CborDiag;
import org.xipki.codec.cbor.StreamCborDecoder;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.CCMParameters;
import org.xipki.codec.x509.DssSigValue;
import org.xipki.codec.x509.ECPrivateKey;
import org.xipki.codec.x509.GCMParameters;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.codec.x509.RSAPrivateKey;
import org.xipki.codec.x509.SubjectPublicKeyInfo;

import java.io.ByteArrayInputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Fuzzes the decoders with mutated valid encodings: a decoder either decodes the input, or
 * throws a CodecException, but never another exception. The objects decoded from mutated input
 * must also be encodable and printable.
 * <p>
 * The seed and the number of iterations can be set with the system properties fuzz.seed and
 * fuzz.iterations, e.g. {@code -Dfuzz.iterations=100000} for a longer run.
 *
 * @author Lijun Liao (xipki)
 */
public class DecoderFuzzTest {

  private interface Decoder {
    void decode(byte[] input) throws Exception;
  }

  private static final long SEED = Long.getLong("fuzz.seed", 20261124L);

  private static final int ITERATIONS = Integer.getInteger("fuzz.iterations", 3000);

  private static final byte[] BOUNDARY_BYTES = {0x00, 0x01, 0x1F, 0x5F, 0x7F, (byte) 0x80,
      (byte) 0x81, (byte) 0x82, (byte) 0x84, (byte) 0x88, (byte) 0x9F, (byte) 0xBF, (byte) 0xF6,
      (byte) 0xFF};

  /** failure key (decoder, exception, location) to an example input. */
  private static final Map<String, String> FAILURES = new TreeMap<>();

  /** the report of the unexpected exceptions of the current test method. */
  private static final ThreadLocal<StringBuilder> REPORT =
      ThreadLocal.withInitial(StringBuilder::new);

  /** the maximal time to decode one input. */
  private static final int TIMEOUT_SECONDS = 2;

  /** decodes the inputs, so that a decoder which does not terminate is detected. */
  private static ExecutorService worker = newWorker();

  private static ExecutorService newWorker() {
    return Executors.newSingleThreadExecutor(r -> {
      Thread t = new Thread(r, "fuzz-decoder");
      t.setDaemon(true);
      return t;
    });
  }

  private static final List<byte[]> ASN1_SEEDS = new ArrayList<>();
  private static final List<byte[]> SPKI_SEEDS = new ArrayList<>();
  private static final List<byte[]> PKCS8_SEEDS = new ArrayList<>();
  private static final List<byte[]> ALGID_SEEDS = new ArrayList<>();
  private static final List<byte[]> RSA_SK_SEEDS = new ArrayList<>();
  private static final List<byte[]> EC_SK_SEEDS = new ArrayList<>();
  private static final List<byte[]> DSS_SEEDS = new ArrayList<>();
  private static final List<byte[]> AEAD_PARAMS_SEEDS = new ArrayList<>();
  private static final List<byte[]> CBOR_SEEDS = new ArrayList<>();
  private static final List<byte[]> C509_PK_SEEDS = new ArrayList<>();
  private static final List<byte[]> C509_SPKI_SEEDS = new ArrayList<>();
  private static final List<byte[]> JSON_SEEDS = new ArrayList<>();

  @BeforeClass
  public static void buildSeeds() throws Exception {
    // keys of the JDK
    List<KeyPair> keyPairs = new ArrayList<>();
    KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
    rsaGen.initialize(1024);
    keyPairs.add(rsaGen.generateKeyPair());
    KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
    ecGen.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair ecKp = ecGen.generateKeyPair();
    keyPairs.add(ecKp);
    for (String alg : new String[] {"Ed25519", "X448", "ML-DSA-44", "ML-KEM-512"}) {
      keyPairs.add(KeyPairGenerator.getInstance(alg).generateKeyPair());
    }
    for (KeyPair kp : keyPairs) {
      SPKI_SEEDS.add(kp.getPublic().getEncoded());
      PKCS8_SEEDS.add(kp.getPrivate().getEncoded());
      ALGID_SEEDS.add(SubjectPublicKeyInfo.fromPublicKey(kp.getPublic()).getAlgorithm()
          .getEncoded());
    }
    ALGID_SEEDS.add(new GCMParameters(new byte[12], 16).getEncoded());
    RSA_SK_SEEDS.add(PrivateKeyInfo.fromPrivateKey(keyPairs.get(0).getPrivate()).privateKey());
    EC_SK_SEEDS.add(PrivateKeyInfo.fromPrivateKey(ecKp.getPrivate()).privateKey());
    EC_SK_SEEDS.add(new org.bouncycastle.asn1.sec.ECPrivateKey(256, java.math.BigInteger.TEN,
        new DERBitString(new byte[65]), new ASN1ObjectIdentifier("1.2.840.10045.3.1.7"))
        .getEncoded());

    Signature ecdsa = Signature.getInstance("SHA256withECDSA");
    ecdsa.initSign(ecKp.getPrivate());
    ecdsa.update(new byte[10]);
    DSS_SEEDS.add(ecdsa.sign());

    byte[] nonce = new byte[12];
    AEAD_PARAMS_SEEDS.add(new GCMParameters(nonce, 12).getEncoded());
    AEAD_PARAMS_SEEDS.add(new GCMParameters(nonce, 16).getEncoded());
    AEAD_PARAMS_SEEDS.add(new CCMParameters(nonce, 8).getEncoded());

    // generic ASN.1: all universal types, tagged, BER with indefinite length
    ASN1Encodable[] values = {ASN1Boolean.TRUE, new ASN1Integer(-5), new ASN1Enumerated(3),
        new DEROctetString(new byte[] {1, 2}), new DERBitString(new byte[] {(byte) 0x80}, 7),
        new ASN1ObjectIdentifier("1.2.840.113549"), new DERUTF8String("ü水"),
        new DERPrintableString("Ab 1"), new DERIA5String("a@b.c"), new DERBMPString("水"),
        new DERUTCTime("260102030405Z"), new DERGeneralizedTime("20260102030405Z"),
        new DERSet(new ASN1Integer(2)), DERNull.INSTANCE};
    ASN1_SEEDS.add(new DERSequence(values).getEncoded());
    List<ASN1Encodable> tagged = new ArrayList<>();
    for (int i = 0; i < values.length; i++) {
      tagged.add(new DERTaggedObject(i % 2 == 0, i, values[i]));
    }
    ASN1_SEEDS.add(new DERSequence(tagged.toArray(new ASN1Encodable[0])).getEncoded());
    ASN1OctetString pieces = new BEROctetString(new ASN1OctetString[] {
        new DEROctetString(new byte[] {1, 2}), new DEROctetString(new byte[] {3})});
    ASN1_SEEDS.add(new BERSequence(new ASN1Encodable[] {
        new BERTaggedObject(false, 0, new BERSequence(new ASN1Integer(7))),
        new BERTaggedObject(false, 1, pieces),
        new BERTaggedObject(true, 2, new BERSequence(new ASN1Integer(8)))})
        .getEncoded(ASN1Encoding.BER));
    ASN1_SEEDS.addAll(SPKI_SEEDS);

    // CBOR: the examples of RFC 8949, Appendix A
    for (String hex : new String[] {"00", "1903e8", "1bffffffffffffffff", "3bffffffffffffffff",
        "c249010000000000000000", "f93c00", "fa47c35000", "fb3ff199999999999a", "f4f5f6f7",
        "c074323031332d30332d32315432303a30343a30305a", "c11a514b67b0", "4401020304",
        "6449455446", "83010203", "8301820203820405", "a201020304", "a26161016162820203",
        "5f42010243030405ff", "7f657374726561646d696e67ff", "9f018202039f0405ffff",
        "bf61610161629f0203ffff", "d82076687474703a2f2f7777772e6578616d706c652e636f6d"}) {
      CBOR_SEEDS.add(Hex.decode(hex));
    }

    // C509 public keys
    for (int alg : new int[] {ConstPublicKeyAlgorithm.rsaEncryption,
        ConstPublicKeyAlgorithm.ec_secp256r1, ConstPublicKeyAlgorithm.ed25519}) {
      C509SubjectPublicKey pk = (alg == ConstPublicKeyAlgorithm.rsaEncryption)
          ? C509KeyPair.generateRSAKeyPair(1024).subjectPublicKey()
          : C509KeyPair.generateKeyPair(alg).subjectPublicKey();
      C509_PK_SEEDS.add(pk.getEncoded());
      C509_SPKI_SEEDS.add(new C509SubjectPublicKeyInfo(pk).getEncoded());
    }
    C509_PK_SEEDS.add(C509KeyPair.generateECKeyPair(ConstPublicKeyAlgorithm.ec_secp256r1, true)
        .subjectPublicKey().getEncoded());
    CBOR_SEEDS.addAll(C509_PK_SEEDS);

    // JSON
    JSON_SEEDS.add(("{\"str\": \"t\\\"\\\\\\n\\u00fc\", \"num\": -12, \"dbl\": 1.5e-3, "
        + "\"b\": true, \"n\": null, \"list\": [1, \"a\", {\"x\": []}, [false]], "
        + "\"map\": {\"k\": {}}}").getBytes(StandardCharsets.UTF_8));
    JSON_SEEDS.add("[1, 2.5, -0.5, 1e2, \"x\", [], {}]".getBytes(StandardCharsets.UTF_8));
    JSON_SEEDS.add("# c\n{\n  // c\n  \"a\": 1\n}\n".getBytes(StandardCharsets.UTF_8));
  }

  @Test
  public void testAsn1() throws Exception {
    fuzz("Asn1Util.readAsn1Object", ASN1_SEEDS, in -> {
      Asn1Primitive p = Asn1Util.readAsn1Object(in);
      p.getEncoded();
      p.toString();
    });
    fuzz("Asn1Sequence.fromEncoded", ASN1_SEEDS, in -> {
      Asn1Sequence s = Asn1Sequence.fromEncoded(in);
      s.getEncoded();
      s.toString();
    });
    fuzz("AlgorithmIdentifier.fromEncoded", ALGID_SEEDS,
        in -> AlgorithmIdentifier.fromEncoded(in).getEncoded());
    assertNoFailures();
  }

  @Test
  public void testX509() throws Exception {
    fuzz("SubjectPublicKeyInfo.fromEncoded", SPKI_SEEDS, in -> {
      SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.fromEncoded(in);
      spki.getEncoded();
      spki.toString();
    });
    fuzz("PrivateKeyInfo.fromEncoded", PKCS8_SEEDS, in -> {
      PrivateKeyInfo pki = PrivateKeyInfo.fromEncoded(in);
      pki.getEncoded();
      pki.toString();
    });
    fuzz("RSAPrivateKey.fromEncoded", RSA_SK_SEEDS, in -> {
      RSAPrivateKey sk = RSAPrivateKey.fromEncoded(in);
      sk.getEncoded();
      sk.toString();
    });
    fuzz("ECPrivateKey.fromEncoded", EC_SK_SEEDS, in -> {
      ECPrivateKey sk = ECPrivateKey.fromEncoded(in);
      sk.getEncoded();
      sk.toString();
    });
    fuzz("DssSigValue.fromEncoded", DSS_SEEDS, in -> DssSigValue.fromEncoded(in).getEncoded());
    fuzz("GCMParameters.fromAsn1", AEAD_PARAMS_SEEDS,
        in -> GCMParameters.fromAsn1(Asn1Sequence.fromEncoded(in)).getEncoded());
    fuzz("CCMParameters.fromAsn1", AEAD_PARAMS_SEEDS,
        in -> CCMParameters.fromAsn1(Asn1Sequence.fromEncoded(in)).getEncoded());
    assertNoFailures();
  }

  @Test
  public void testCbor() throws Exception {
    fuzz("ByteArrayCborDecoder.readNext", CBOR_SEEDS, in -> {
      Object o = new ByteArrayCborDecoder(in).readNext();
      String.valueOf(o);
    });
    fuzz("StreamCborDecoder.readNext", CBOR_SEEDS,
        in -> String.valueOf(new StreamCborDecoder(new ByteArrayInputStream(in)).readNext()));
    fuzz("ByteArrayCborDecoder.readEncodedItem", CBOR_SEEDS,
        in -> new ByteArrayCborDecoder(in).readEncodedItem());
    fuzz("CborDiag.print", CBOR_SEEDS,
        in -> new CborDiag(in).print(OutputStream.nullOutputStream()));
    assertNoFailures();
  }

  @Test
  public void testC509() throws Exception {
    fuzz("C509SubjectPublicKey.parse", C509_PK_SEEDS, in -> {
      C509SubjectPublicKey pk = C509SubjectPublicKey.parse(in);
      pk.getEncoded();
      pk.toString();
      // only registered algorithms have an X.509 AlgorithmIdentifier
      if (ConstPublicKeyAlgorithm.isRegistered(pk.algorithm())) {
        pk.toX509SubjectPublicKey();
      }
    });
    fuzz("C509SubjectPublicKeyInfo.parse", C509_SPKI_SEEDS, in -> {
      C509SubjectPublicKeyInfo info = C509SubjectPublicKeyInfo.parse(in);
      info.getEncoded();
      info.toString();
    });
    assertNoFailures();
  }

  @Test
  public void testJson() throws Exception {
    fuzz("JsonParser.parseMap", JSON_SEEDS, in -> JsonParser.parseMap(in, false));
    fuzz("JsonParser.parseMap(comments)", JSON_SEEDS, in -> JsonParser.parseMap(in, true));
    fuzz("JsonParser.parseList", JSON_SEEDS, in -> JsonParser.parseList(in, false));
    assertNoFailures();
  }

  /**
   * Decodes mutations of the seeds, and fails with all kinds of unexpected exceptions found:
   * one example input per decoder, exception class and location.
   */
  private static void fuzz(String name, List<byte[]> seeds, Decoder decoder) throws Exception {
    // only the seeds which the decoder accepts, e.g. JsonParser.parseMap() rejects a list.
    List<byte[]> validSeeds = new ArrayList<>();
    for (byte[] seed : seeds) {
      try {
        decoder.decode(seed);
        validSeeds.add(seed);
      } catch (CodecException e) {
        // not a seed for this decoder
      }
    }
    Assert.assertFalse(name + ": no valid seed", validSeeds.isEmpty());
    seeds = validSeeds;

    Random rnd = new Random(SEED ^ name.hashCode());
    List<String> newFailures = new ArrayList<>();
    for (int i = 0; i < ITERATIONS; i++) {
      byte[] input = mutate(seeds.get(rnd.nextInt(seeds.size())), rnd);
      Future<?> future = worker.submit(() -> {
        decoder.decode(input);
        return null;
      });

      Throwable t;
      try {
        future.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        continue;
      } catch (ExecutionException e) {
        t = e.getCause();
        if (t instanceof CodecException) {
          // expected for invalid input
          continue;
        }
      } catch (TimeoutException e) {
        // the decoder does not terminate: a thread cannot be stopped, abandon the worker and
        // this decoder, so that the hanging threads do not accumulate.
        future.cancel(true);
        worker.shutdownNow();
        worker = newWorker();
        String key = name + ": HANG (no result after " + TIMEOUT_SECONDS + " s)";
        FAILURES.put(key, Hex.encode(input));
        newFailures.add(key);
        break;
      }

      String key = name + ": " + t.getClass().getName() + " at " + location(t);
      if (!FAILURES.containsKey(key)) {
        FAILURES.put(key, Hex.encode(input) + "\n      " + t.getMessage());
        newFailures.add(key);
      }
    }

    if (!newFailures.isEmpty()) {
      StringBuilder sb = new StringBuilder(name + ": " + newFailures.size()
          + " kinds of unexpected exceptions (seed " + SEED + "):");
      for (String key : newFailures) {
        sb.append("\n  ").append(key).append("\n    input: ").append(FAILURES.get(key));
      }
      REPORT.get().append(sb).append('\n');
    }
  }

  /** Fails with the unexpected exceptions found by the fuzz calls of the current test. */
  private static void assertNoFailures() {
    String report = REPORT.get().toString();
    REPORT.get().setLength(0);
    if (!report.isEmpty()) {
      Assert.fail("\n" + report);
    }
  }

  private static String location(Throwable t) {
    for (StackTraceElement e : t.getStackTrace()) {
      if (e.getClassName().startsWith("org.xipki.codec.")
          && !e.getClassName().startsWith("org.xipki.codec.test.")) {
        return e.getClassName().substring("org.xipki.codec.".length()) + "." + e.getMethodName()
            + ":" + e.getLineNumber();
      }
    }
    StackTraceElement[] st = t.getStackTrace();
    return st.length == 0 ? "?" : st[0].toString();
  }

  private static byte[] mutate(byte[] seed, Random rnd) {
    byte[] b = seed.clone();
    int n = 1 + rnd.nextInt(3);
    for (int m = 0; m < n; m++) {
      int op = rnd.nextInt(8);
      if (b.length == 0) {
        op = 3;
      }
      int pos = b.length == 0 ? 0 : rnd.nextInt(b.length);
      switch (op) {
        case 0: // flip a bit
          b[pos] ^= (byte) (1 << rnd.nextInt(8));
          break;
        case 1: // random byte
          b[pos] = (byte) rnd.nextInt(256);
          break;
        case 2: // truncate
          b = Arrays.copyOf(b, pos);
          break;
        case 3: { // append
          byte[] extra = new byte[1 + rnd.nextInt(8)];
          rnd.nextBytes(extra);
          byte[] nb = Arrays.copyOf(b, b.length + extra.length);
          System.arraycopy(extra, 0, nb, b.length, extra.length);
          b = nb;
          break;
        }
        case 4: { // insert a byte
          byte[] nb = new byte[b.length + 1];
          System.arraycopy(b, 0, nb, 0, pos);
          nb[pos] = BOUNDARY_BYTES[rnd.nextInt(BOUNDARY_BYTES.length)];
          System.arraycopy(b, pos, nb, pos + 1, b.length - pos);
          b = nb;
          break;
        }
        case 5: { // delete a byte
          byte[] nb = new byte[b.length - 1];
          System.arraycopy(b, 0, nb, 0, pos);
          System.arraycopy(b, pos + 1, nb, pos, b.length - pos - 1);
          b = nb;
          break;
        }
        case 6: // boundary value, e.g. length octets
          b[pos] = BOUNDARY_BYTES[rnd.nextInt(BOUNDARY_BYTES.length)];
          break;
        default: { // duplicate a slice
          int len = Math.min(b.length - pos, 1 + rnd.nextInt(16));
          byte[] nb = new byte[b.length + len];
          System.arraycopy(b, 0, nb, 0, pos + len);
          System.arraycopy(b, pos, nb, pos + len, b.length - pos);
          b = nb;
          break;
        }
      }
    }
    return b;
  }

}
