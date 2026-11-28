// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.crypto.core.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.Hex;
import org.xipki.codec.exception.CodecException;
import org.xipki.crypto.core.KemEncapKey;
import org.xipki.crypto.core.KemEncapsulation;
import org.xipki.crypto.core.pem.PemReader;

import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.TreeMap;

/**
 * Fuzzes the decoders of crypto-core with mutated valid encodings: KemEncapKey.decode() either
 * decodes the input or throws a CodecException, PemReader either reads or throws an IOException.
 * <p>
 * The seed and the number of iterations can be set with the system properties fuzz.seed and
 * fuzz.iterations.
 *
 * @author Lijun Liao (xipki)
 */
public class CoreDecoderFuzzTest {

  private interface Decoder {
    void decode(byte[] input) throws Exception;
  }

  private static final long SEED = Long.getLong("fuzz.seed", 20261124L);

  private static final int ITERATIONS = Integer.getInteger("fuzz.iterations", 3000);

  @Test
  public void testKemEncapKey() throws Exception {
    List<byte[]> seeds = new ArrayList<>();
    seeds.add(new KemEncapKey("master-1", new KemEncapsulation(
        KemEncapsulation.ALG_KMAC_MLKEM_HMAC, new byte[48], new byte[32])).getEncoded());
    seeds.add(new KemEncapKey("", new KemEncapsulation(
        KemEncapsulation.ALG_KMAC_COMPOSITE_MLKEM_HMAC, new byte[1], new byte[0])).getEncoded());

    fuzz("KemEncapKey.decode", seeds, CodecException.class, in -> {
      KemEncapKey key = KemEncapKey.decode(in);
      Assert.assertArrayEquals(in, key.getEncoded());
    });
  }

  @Test
  public void testPemReader() throws Exception {
    byte[] content = new byte[100];
    for (int i = 0; i < content.length; i++) {
      content[i] = (byte) i;
    }
    String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
        .encodeToString(content);
    List<byte[]> seeds = new ArrayList<>();
    seeds.add(("text\n-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n"
        + "-----BEGIN X509 CRL-----\nAQID\n-----END X509 CRL-----\n")
        .getBytes(StandardCharsets.US_ASCII));
    seeds.add(("-----BEGIN RSA PRIVATE KEY-----\r\nProc-Type: 4,ENCRYPTED\r\n"
        + "DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\r\n\r\n" + b64
        + "\r\n-----END RSA PRIVATE KEY-----\r\n").getBytes(StandardCharsets.US_ASCII));

    fuzz("PemReader.readPemObject", seeds, IOException.class, in -> {
      try (PemReader reader = new PemReader(
          new StringReader(new String(in, StandardCharsets.ISO_8859_1)))) {
        while (reader.readPemObject() != null) {
          // read all objects
        }
      }
    });
  }

  private static void fuzz(String name, List<byte[]> seeds,
                           Class<? extends Exception> allowed, Decoder decoder) throws Exception {
    for (byte[] seed : seeds) {
      decoder.decode(seed);
    }

    Map<String, String> failures = new TreeMap<>();
    Random rnd = new Random(SEED ^ name.hashCode());
    for (int i = 0; i < ITERATIONS; i++) {
      byte[] input = mutate(seeds.get(rnd.nextInt(seeds.size())), rnd);
      try {
        decoder.decode(input);
      } catch (Throwable t) {
        if (allowed.isInstance(t)) {
          continue;
        }
        String key = t.getClass().getName() + " at " + location(t);
        failures.putIfAbsent(key, Hex.encode(input) + "\n      " + t.getMessage());
      }
    }

    if (!failures.isEmpty()) {
      StringBuilder sb = new StringBuilder(name + ": " + failures.size()
          + " kinds of unexpected exceptions (seed " + SEED + "):");
      for (Map.Entry<String, String> e : failures.entrySet()) {
        sb.append("\n  ").append(e.getKey()).append("\n    input: ").append(e.getValue());
      }
      Assert.fail(sb.toString());
    }
  }

  private static String location(Throwable t) {
    for (StackTraceElement e : t.getStackTrace()) {
      if (e.getClassName().startsWith("org.xipki.")
          && !e.getClassName().startsWith("org.xipki.crypto.core.test.")) {
        return e.getClassName() + "." + e.getMethodName() + ":" + e.getLineNumber();
      }
    }
    StackTraceElement[] st = t.getStackTrace();
    return st.length == 0 ? "?" : st[0].toString();
  }

  private static byte[] mutate(byte[] seed, Random rnd) {
    byte[] b = seed.clone();
    int n = 1 + rnd.nextInt(3);
    for (int m = 0; m < n; m++) {
      int pos = b.length == 0 ? 0 : rnd.nextInt(b.length);
      int op = b.length == 0 ? 3 : rnd.nextInt(5);
      switch (op) {
        case 0: // flip a bit
          b[pos] ^= (byte) (1 << rnd.nextInt(8));
          break;
        case 1: // random byte, including the PEM delimiters
          b[pos] = (byte) "-:\n\r =AZaz09+/\u0000ÿ".charAt(rnd.nextInt(16));
          break;
        case 2: // truncate
          b = Arrays.copyOf(b, pos);
          break;
        case 3: { // insert a byte
          byte[] nb = new byte[b.length + 1];
          System.arraycopy(b, 0, nb, 0, pos);
          nb[pos] = (byte) rnd.nextInt(256);
          System.arraycopy(b, pos, nb, pos + 1, b.length - pos);
          b = nb;
          break;
        }
        default: { // delete a byte
          byte[] nb = new byte[b.length - 1];
          System.arraycopy(b, 0, nb, 0, pos);
          System.arraycopy(b, pos + 1, nb, pos, b.length - pos - 1);
          b = nb;
          break;
        }
      }
    }
    return b;
  }

}
