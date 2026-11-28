// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.codec.test.asn1;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.Hex;
import org.xipki.codec.asn1.Asn1BitString;
import org.xipki.codec.asn1.Asn1Boolean;
import org.xipki.codec.asn1.Asn1Enumerated;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1TaggedObject;
import org.xipki.codec.asn1.Asn1Util;
import org.xipki.codec.asn1.FlagsBitString;
import org.xipki.codec.asn1.IntegerSeq;
import org.xipki.codec.exception.CodecException;

import java.math.BigInteger;
import java.time.Instant;
import java.util.Iterator;
import java.util.List;
import java.util.NoSuchElementException;

/**
 * Tests Asn1Util, Asn1BitString, FlagsBitString, IntegerSeq and the size dependent encodings,
 * compared with BouncyCastle where possible.
 *
 * @author Lijun Liao (xipki)
 */
public class Asn1UtilTest {

  /** Flags with the names of the first 4 bits. */
  private static class MyFlags extends FlagsBitString {

    static final MyFlags A = new MyFlags(0);
    static final MyFlags B = new MyFlags(1);
    static final MyFlags D = new MyFlags(3);

    MyFlags(int... indexes) {
      super(indexes);
    }

    MyFlags(MyFlags... flags) {
      super(flags);
    }

    MyFlags(List<MyFlags> flags) {
      super(flags);
    }

    MyFlags(Asn1BitString flags) {
      super(flags);
    }

    @Override
    protected List<String> getFlagNames() {
      return List.of("a", "b", "c", "d");
    }
  }

  @Test
  public void testBitStringBits() throws Exception {
    // bits 0, 3 and 9 are set
    Asn1BitString bs = new Asn1BitString(new int[] {0, 3, 9});
    Assert.assertEquals(10, bs.getNumOfBits());
    Assert.assertEquals(6, bs.getUnusedBits());
    Assert.assertArrayEquals(new boolean[] {true, false, false, true, false, false, false, false,
        false, true}, bs.toBooleans());
    Assert.assertFalse(bs.isBitSet(10));
    Assert.assertFalse(bs.isBitSet(100));
    Assert.assertThrows(IllegalStateException.class, bs::getAlignedOctets);

    Assert.assertTrue(bs.containsAllSetBits(new Asn1BitString(new int[] {0, 9})));
    Assert.assertTrue(bs.containsAllSetBits(new Asn1BitString(new int[0])));
    Assert.assertFalse(bs.containsAllSetBits(new Asn1BitString(new int[] {0, 1})));
    Assert.assertFalse(bs.containsAllSetBits(new Asn1BitString(new int[] {10})));

    // bits set in the unused bits are ignored
    Asn1BitString padded = new Asn1BitString(new byte[] {(byte) 0xff}, 4);
    Assert.assertEquals(4, padded.toBooleans().length);
    Assert.assertFalse(padded.isBitSet(4));

    Asn1BitString aligned = new Asn1BitString(new byte[] {1, 2});
    Assert.assertArrayEquals(new byte[] {1, 2}, aligned.getAlignedOctets());
    Assert.assertTrue(aligned.isBitSet(7));

    // decoding, compared with BouncyCastle
    byte[] bcEncoded = new DERBitString(new byte[] {(byte) 0x90, 0x40}, 6).getEncoded();
    Asn1BitString decoded = Asn1BitString.fromEncoded(bcEncoded);
    Assert.assertEquals(bs, decoded);
    Assert.assertEquals(bs.hashCode(), decoded.hashCode());
    Assert.assertNotEquals(bs, new Asn1BitString(new byte[] {(byte) 0x90, 0x40}, 5));
    Assert.assertNotEquals(bs, new Asn1Integer(1));
    Assert.assertFalse(bs.toString().isEmpty());
    Assert.assertFalse(aligned.toString().isEmpty());

    Assert.assertThrows(IllegalArgumentException.class, () -> new Asn1BitString(new byte[1], 8));
    Assert.assertThrows(CodecException.class, () -> Asn1BitString.fromEncoded(new byte[] {4, 0}));
  }

  @Test
  public void testFlagsBitString() throws Exception {
    MyFlags ad = new MyFlags(MyFlags.A, MyFlags.D);
    Assert.assertEquals("030204" + "90", Hex.encode(ad.getEncoded()));
    Assert.assertTrue(ad.hasFlag(MyFlags.A));
    Assert.assertTrue(ad.hasFlag(MyFlags.D));
    Assert.assertFalse(ad.hasFlag(MyFlags.B));
    Assert.assertTrue(ad.hasFlag(new MyFlags(MyFlags.A, MyFlags.D)));
    Assert.assertFalse(ad.hasFlag(new MyFlags(MyFlags.A, MyFlags.B)));
    Assert.assertArrayEquals(new boolean[] {true, false, false, true}, ad.toBooleans());
    Assert.assertEquals(ad.getFlags(), new MyFlags(List.of(MyFlags.D, MyFlags.A)).getFlags());
    Assert.assertEquals(ad.getFlags(), new MyFlags(0, 3).getFlags());
    Assert.assertEquals(ad.getFlags(), new MyFlags(ad.getFlags()).getFlags());

    Assert.assertEquals("b", ad.getFlagName(1));
    Assert.assertEquals("flagIndex 9", ad.getFlagName(9));
    Assert.assertEquals("flagIndex -1", ad.getFlagName(-1));
    Assert.assertTrue(ad.toString().contains("[a, d]"));
    Assert.assertTrue(new MyFlags(9).toString().contains("[flagIndex 9]"));

    // no flags
    for (MyFlags none : new MyFlags[] {new MyFlags((int[]) null), new MyFlags(new MyFlags[0]),
        new MyFlags((List<MyFlags>) null)}) {
      Assert.assertEquals("030100", Hex.encode(none.getEncoded()));
      Assert.assertFalse(none.hasFlag(MyFlags.A));
    }
  }

  @Test
  public void testDsaSignatureConversion() throws Exception {
    byte[] r = Hex.decode("00" + "11".repeat(31));
    byte[] s = Hex.decode("ff".repeat(32));
    byte[] plain = new byte[64];
    System.arraycopy(r, 0, plain, 0, 32);
    System.arraycopy(s, 0, plain, 32, 32);

    byte[] bcX962 = new DERSequence(new ASN1Encodable[] {
        new ASN1Integer(new BigInteger(1, r)), new ASN1Integer(new BigInteger(1, s))}).getEncoded();
    Assert.assertArrayEquals(bcX962, Asn1Util.dsaSigPlainToX962(plain));
    Assert.assertArrayEquals(plain, Asn1Util.dsaSigX962ToPlain(bcX962, 32));

    // r is padded with leading zeros
    byte[] smallX962 = new DERSequence(new ASN1Encodable[] {
        new ASN1Integer(1), new ASN1Integer(2)}).getEncoded();
    byte[] smallPlain = new byte[64];
    smallPlain[31] = 1;
    smallPlain[63] = 2;
    Assert.assertArrayEquals(smallPlain, Asn1Util.dsaSigX962ToPlain(smallX962, 32));

    // invalid input is returned as it is
    byte[] odd = new byte[63];
    Assert.assertSame(odd, Asn1Util.dsaSigPlainToX962(odd));
    byte[] notX962 = {1, 2, 3};
    Assert.assertSame(notX962, Asn1Util.dsaSigX962ToPlain(notX962, 32));
  }

  @Test
  public void testConversionHelpers() throws Exception {
    Assert.assertNull(Asn1Util.toIA5Strings((String[]) null));
    Assert.assertNull(Asn1Util.toPrintableStrings((String[]) null));
    Assert.assertNull(Asn1Util.toUtf8Strings((String[]) null));
    Assert.assertEquals("b", Asn1Util.toIA5Strings("a", "b")[1].getString());
    Assert.assertEquals("b", Asn1Util.toPrintableStrings("a", "b")[1].getString());
    Assert.assertEquals("b", Asn1Util.toUtf8Strings("a", "b")[1].getString());
    Assert.assertThrows(IllegalArgumentException.class, () -> Asn1Util.toUtf8Strings("a", null));

    Assert.assertNull(Asn1Util.toIA5String(null));
    Assert.assertNull(Asn1Util.toPrintableString(null));
    Assert.assertNull(Asn1Util.toBMPString(null));
    Assert.assertNull(Asn1Util.toUtf8String(null));
    Assert.assertNull(Asn1Util.fromAsn1((org.xipki.codec.asn1.AbstractAsn1String) null));
    Assert.assertEquals("x", Asn1Util.fromAsn1(Asn1Util.toBMPString("x")));
    Assert.assertEquals("x", Asn1Util.fromAsn1(Asn1Util.toIA5String("x")));
    Assert.assertEquals("x", Asn1Util.fromAsn1(Asn1Util.toPrintableString("x")));
    Assert.assertEquals("x", Asn1Util.fromAsn1(Asn1Util.toUtf8String("x")));

    Assert.assertNull(Asn1Util.toBitString(null));
    Assert.assertNull(Asn1Util.fromAsn1((Asn1BitString) null));
    Assert.assertArrayEquals(new byte[] {1}, Asn1Util.fromAsn1(Asn1Util.toBitString(new byte[] {1})));
    Assert.assertNull(Asn1Util.toOctetString(null));
    Assert.assertNull(Asn1Util.fromAsn1((org.xipki.codec.asn1.Asn1OctetString) null));
    Assert.assertArrayEquals(new byte[] {1},
        Asn1Util.fromAsn1(Asn1Util.toOctetString(new byte[] {1})));

    Assert.assertNull(Asn1Util.toBoolean(null));
    Assert.assertNull(Asn1Util.fromAsn1((Asn1Boolean) null));
    Assert.assertEquals(Boolean.TRUE, Asn1Util.fromAsn1(Asn1Util.toBoolean(true)));

    Assert.assertNull(Asn1Util.toInteger((BigInteger) null));
    Assert.assertNull(Asn1Util.toInteger((Integer) null));
    Assert.assertNull(Asn1Util.toInteger((Long) null));
    Assert.assertNull(Asn1Util.fromAsn1((Asn1Integer) null));
    Assert.assertNull(Asn1Util.fromAsn1Int(null));
    Assert.assertNull(Asn1Util.fromAsn1Long(null));
    Assert.assertEquals(BigInteger.TEN, Asn1Util.fromAsn1(Asn1Util.toInteger(BigInteger.TEN)));
    Assert.assertEquals(Integer.valueOf(7), Asn1Util.fromAsn1Int(Asn1Util.toInteger(7)));
    Assert.assertEquals(Long.valueOf(1L << 40),
        Asn1Util.fromAsn1Long(Asn1Util.toInteger(1L << 40)));
    Assert.assertThrows(ArithmeticException.class,
        () -> Asn1Util.fromAsn1Int(Asn1Util.toInteger(1L << 40)));

    Instant time = Instant.parse("2026-01-02T03:04:05Z");
    Assert.assertNull(Asn1Util.toGeneralizedDate(null));
    Assert.assertNull(Asn1Util.toUtcTime(null));
    Assert.assertNull(Asn1Util.fromAsn1((org.xipki.codec.asn1.AbstractAsn1Time) null));
    Assert.assertEquals(time, Asn1Util.fromAsn1(Asn1Util.toGeneralizedDate(time)));
    Assert.assertEquals(time, Asn1Util.fromAsn1(Asn1Util.toUtcTime(time)));
  }

  @Test
  public void testEnumeratedSizes() throws Exception {
    // 1, 2, 3 and 4 octets
    for (int v : new int[] {0, 0x7f, 0x80, 0x7fff, 0x8000, 0x7fffff, 0x800000,
        Integer.MAX_VALUE}) {
      byte[] bcEncoded = new ASN1Enumerated(v).getEncoded();
      Asn1Enumerated e = new Asn1Enumerated(v);
      Assert.assertEquals("value " + v, Hex.encode(bcEncoded), Hex.encode(e.getEncoded()));
      Assert.assertEquals(v, Asn1Enumerated.fromEncoded(bcEncoded).getValue());
    }
    Assert.assertThrows(IllegalArgumentException.class, () -> new Asn1Enumerated(-1));
  }

  @Test
  public void testLargeTagNumbers() throws Exception {
    // tag numbers encoded in 1 to 5 octets after the initial octet
    for (int tagNo : new int[] {30, 31, 127, 128, 0x3fff, 0x4000, 0x1fffff, 0x200000,
        0xfffffff, 0x10000000, Integer.MAX_VALUE}) {
      byte[] bcEncoded = new DERTaggedObject(true, tagNo, DERNull.INSTANCE).getEncoded();
      Asn1TaggedObject t = Asn1TaggedObject.newExplicit(tagNo, org.xipki.codec.asn1.Asn1Null.INSTANCE);
      Assert.assertEquals("tagNo " + tagNo, Hex.encode(bcEncoded), Hex.encode(t.getEncoded()));
      Assert.assertEquals("tagNo " + tagNo, tagNo, Asn1TaggedObject.fromEncoded(bcEncoded).getTagNo());

      // nested: the length of the outer object depends on the size of the inner tag.
      byte[] bcNested = new DERTaggedObject(true, 1,
          new DERTaggedObject(true, tagNo, DERNull.INSTANCE)).getEncoded();
      Assert.assertEquals("nested tagNo " + tagNo, Hex.encode(bcNested),
          Hex.encode(Asn1TaggedObject.newExplicit(1, t).getEncoded()));
    }
  }

  @Test
  public void testLongLengths() throws Exception {
    // lengths encoded in 1 to 4 octets
    for (int len : new int[] {0, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x10000}) {
      byte[] content = new byte[len];
      byte[] bcEncoded = new org.bouncycastle.asn1.DEROctetString(content).getEncoded();
      byte[] encoded = new org.xipki.codec.asn1.Asn1OctetString(content).getEncoded();
      Assert.assertEquals("len " + len, bcEncoded.length, encoded.length);
      Assert.assertArrayEquals("len " + len, bcEncoded, encoded);

      // in an explicitly tagged object
      byte[] bcTagged = new DERTaggedObject(true, 0,
          new org.bouncycastle.asn1.DEROctetString(content)).getEncoded();
      Assert.assertArrayEquals("tagged len " + len, bcTagged, Asn1TaggedObject.newExplicit(0,
          new org.xipki.codec.asn1.Asn1OctetString(content)).getEncoded());
    }
  }

  @Test
  public void testIntegerSeq() throws Exception {
    byte[] bcEncoded = new DERSequence(new ASN1Encodable[] {
        new ASN1Integer(1), new ASN1Integer(-2), new ASN1Integer(300)}).getEncoded();

    IntegerSeq[] seqs = {
        new IntegerSeq(1, 1, -2, 300),
        new IntegerSeq(1, 1L, -2L, 300L),
        new IntegerSeq(1, BigInteger.ONE, BigInteger.valueOf(-2), BigInteger.valueOf(300)),
        new IntegerSeq(1, new Asn1Integer(1), new Asn1Integer(-2), new Asn1Integer(300)),
        new IntegerSeq(1, List.of(new Asn1Integer(1), new Asn1Integer(-2), new Asn1Integer(300))),
        IntegerSeq.ofBigIntegers(1,
            List.of(BigInteger.ONE, BigInteger.valueOf(-2), BigInteger.valueOf(300))),
        new IntegerSeq(1, Asn1Sequence.fromEncoded(bcEncoded)),
        IntegerSeq.fromAsn1(1, Asn1Sequence.fromEncoded(bcEncoded))};

    for (IntegerSeq seq : seqs) {
      Assert.assertArrayEquals(bcEncoded, seq.getEncoded());
      Assert.assertEquals(3, seq.size());
      Assert.assertFalse(seq.isEmpty());
      Assert.assertEquals(new Asn1Integer(300), seq.get(2));
      Assert.assertEquals(seqs[0], seq);
      Assert.assertEquals(seqs[0].hashCode(), seq.hashCode());
      Assert.assertEquals(3, seq.getEntries().size());
      Assert.assertFalse(seq.toString().isEmpty());
    }

    // the iterator
    Iterator<Asn1Integer> it = seqs[0].iterator();
    Assert.assertEquals(new Asn1Integer(1), it.next());
    Assert.assertEquals(new Asn1Integer(-2), it.next());
    Assert.assertEquals(new Asn1Integer(300), it.next());
    Assert.assertFalse(it.hasNext());
    Assert.assertThrows(NoSuchElementException.class, it::next);

    // minimal size
    Assert.assertTrue(new IntegerSeq(0, new int[0]).isEmpty());
    Assert.assertThrows(IllegalArgumentException.class, () -> new IntegerSeq(1, new int[0]));
    Assert.assertThrows(CodecException.class,
        () -> IntegerSeq.fromAsn1(4, Asn1Sequence.fromEncoded(bcEncoded)));
    Assert.assertThrows(CodecException.class,
        () -> new IntegerSeq(4, Asn1Sequence.fromEncoded(bcEncoded)));
    // null elements
    Assert.assertThrows(IllegalArgumentException.class,
        () -> new IntegerSeq(0, BigInteger.ONE, null));
    Assert.assertThrows(IllegalArgumentException.class,
        () -> IntegerSeq.ofBigIntegers(0, java.util.Arrays.asList(BigInteger.ONE, null)));
    // not an INTEGER
    byte[] mixed = new DERSequence(new ASN1Encodable[] {
        new ASN1Integer(1), DERNull.INSTANCE}).getEncoded();
    Assert.assertThrows(CodecException.class,
        () -> IntegerSeq.fromAsn1(0, Asn1Sequence.fromEncoded(mixed)));
    Assert.assertThrows(CodecException.class,
        () -> new IntegerSeq(0, Asn1Sequence.fromEncoded(mixed)));
  }

}
