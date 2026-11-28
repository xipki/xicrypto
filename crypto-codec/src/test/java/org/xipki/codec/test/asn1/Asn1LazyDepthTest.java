// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.codec.test.asn1;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.asn1.Asn1Decoder;
import org.xipki.codec.asn1.Asn1Encoding;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1TaggedObject;
import org.xipki.codec.exception.CodecException;

import java.io.ByteArrayOutputStream;

/**
 * Tests that {@link Asn1Decoder#MAX_DEPTH} also applies across the lazily decoded values of the
 * tagged objects (the same class of vulnerability as the Bouncy Castle CVE-2026-13506).
 *
 * @author Lijun Liao (xipki)
 */
public class Asn1LazyDepthTest {

  private static byte[] tlv(int tag, byte[] value) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(tag);
    int n = value.length;
    if (n < 0x80) {
      out.write(n);
    } else if (n < 0x100) {
      out.write(0x81);
      out.write(n);
    } else if (n < 0x10000) {
      out.write(0x82);
      out.write(n >> 8);
      out.write(n);
    } else {
      out.write(0x83);
      out.write(n >> 16);
      out.write(n >> 8);
      out.write(n);
    }
    out.writeBytes(value);
    return out.toByteArray();
  }

  /**
   * SEQUENCE { [0] EXPLICIT SEQUENCE { [0] EXPLICIT SEQUENCE { ... NULL } } }, levels times.
   */
  private static byte[] nestedExplicit(int levels) {
    byte[] v = tlv(0x30, new byte[] {5, 0});
    for (int i = 0; i < levels; i++) {
      v = tlv(0x30, tlv(0xA0, v));
    }
    return v;
  }

  /**
   * SEQUENCE { [0] IMPLICIT SEQUENCE { [0] IMPLICIT SEQUENCE { ... NULL } } }, levels times.
   */
  private static byte[] nestedImplicit(int levels) {
    byte[] v = new byte[] {5, 0};
    for (int i = 0; i < levels; i++) {
      v = tlv(0xA0, v);
    }
    return tlv(0x30, v);
  }

  /**
   * Walks down the nested structure as a schema-driven (recursive) parser would do.
   * @return number of walked levels.
   */
  private static int walk(byte[] encoded, boolean explicit) throws CodecException {
    Asn1Sequence seq = Asn1Sequence.fromEncoded(encoded);
    int levels = 0;
    while (true) {
      Asn1Primitive first = seq.getObjectAt(0);
      if (!(first instanceof Asn1TaggedObject)) {
        return levels;
      }
      Asn1TaggedObject tagged = (Asn1TaggedObject) first;
      seq = explicit ? tagged.getExplicitSequenceBase()
          : (Asn1Sequence) tagged.getImplicitBase(0x10);
      levels++;
    }
  }

  @Test
  public void explicitWithinLimit() throws CodecException {
    // each level counts the SEQUENCE and the tagged object
    int levels = (Asn1Decoder.MAX_DEPTH - 2) / 2;
    Assert.assertEquals(levels, walk(nestedExplicit(levels), true));
  }

  @Test
  public void explicitBeyondLimit() {
    int levels = 5000;
    CodecException ex = Assert.assertThrows(CodecException.class,
        () -> walk(nestedExplicit(levels), true));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("nesting depth exceeds"));
  }

  @Test
  public void implicitWithinLimit() throws CodecException {
    int levels = Asn1Decoder.MAX_DEPTH - 2;
    Assert.assertEquals(levels, walk(nestedImplicit(levels), false));
  }

  @Test
  public void implicitBeyondLimit() {
    int levels = 5000;
    CodecException ex = Assert.assertThrows(CodecException.class,
        () -> walk(nestedImplicit(levels), false));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("nesting depth exceeds"));
  }

  @Test
  public void derEncodingOfDeepValueKeepsBytes() throws CodecException {
    // DER-encoding of a too deep value does not fail, the value is kept as it is.
    byte[] encoded = nestedExplicit(5000);
    Asn1Sequence seq = Asn1Sequence.fromEncoded(encoded);
    Assert.assertArrayEquals(encoded, seq.getEncoded(Asn1Encoding.DER));
  }

  @Test
  public void explicitOneBeyondLimit() {
    int levels = (Asn1Decoder.MAX_DEPTH - 2) / 2 + 1;
    Assert.assertThrows(CodecException.class, () -> walk(nestedExplicit(levels), true));
  }

}
