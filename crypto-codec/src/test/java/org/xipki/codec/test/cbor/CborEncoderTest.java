// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.codec.test.cbor;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.Hex;
import org.xipki.codec.cbor.ByteArrayCborDecoder;
import org.xipki.codec.cbor.ByteArrayCborEncoder;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.cbor.CborTaggedObject;
import org.xipki.codec.cbor.StreamCborDecoder;
import org.xipki.codec.cbor.StreamCborEncoder;
import org.xipki.codec.exception.CodecException;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CborEncoder test: encodes the examples of RFC 8949, Appendix A, and decodes them again.
 *
 * @author Lijun Liao (xipki)
 */
public class CborEncoderTest {

  private interface Writer {
    void write(CborEncoder encoder) throws CodecException;
  }

  private interface Reader<T> {
    T read(CborDecoder decoder) throws CodecException;
  }

  @Test
  public void testUnsignedIntegers() throws Exception {
    long[] values = {0, 1, 10, 23, 24, 25, 100, 1000, 1000000, 1000000000000L, Long.MAX_VALUE};
    String[] hexes = {"00", "01", "0a", "17", "1818", "1819", "1864", "1903e8", "1a000f4240",
        "1b000000e8d4a51000", "1b7fffffffffffffff"};
    for (int i = 0; i < values.length; i++) {
      long v = values[i];
      assertRoundTrip(hexes[i], e -> e.writeLong(v), CborDecoder::readLong, v);
    }

    BigInteger max64 = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    assertRoundTrip("1bffffffffffffffff", e -> e.writeUint(max64), CborDecoder::readUint, max64);
    assertRoundTrip("1864", e -> e.writeUint(BigInteger.valueOf(100)),
        CborDecoder::readUint, BigInteger.valueOf(100));

    Assert.assertThrows(IllegalArgumentException.class,
        () -> new ByteArrayCborEncoder().writeUint(BigInteger.ONE.shiftLeft(64)));
    Assert.assertThrows(IllegalArgumentException.class,
        () -> new ByteArrayCborEncoder().writeUint(BigInteger.valueOf(-1)));
    // 2^64 - 1 does not fit in a signed long
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("1bffffffffffffffff")).readLong());
  }

  @Test
  public void testNegativeIntegers() throws Exception {
    long[] values = {-1, -10, -100, -1000, Long.MIN_VALUE};
    String[] hexes = {"20", "29", "3863", "3903e7", "3b7fffffffffffffff"};
    for (int i = 0; i < values.length; i++) {
      long v = values[i];
      assertRoundTrip(hexes[i], e -> e.writeLong(v), CborDecoder::readLong, v);
    }

    assertRoundTrip("3903e7", e -> e.writeInt(-1000), CborDecoder::readInt, -1000);

    BigInteger minNeg64 = BigInteger.ONE.shiftLeft(64).negate();
    Assert.assertEquals("3bffffffffffffffff", encode(e -> e.writeNegInt64(minNeg64)));
    Assert.assertEquals("3b0000000000000000",
        encode(e -> e.writeNegInt64(BigInteger.valueOf(-1))));
    Assert.assertEquals("3b0000000000000063",
        encode(e -> e.writeNegInt64(BigInteger.valueOf(-100))));
    for (CborDecoder d : decoders("3b0000000000000063")) {
      Assert.assertEquals(-100, d.readLong());
    }
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborEncoder().writeNegInt64(BigInteger.ZERO));
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborEncoder().writeNegInt64(minNeg64.subtract(BigInteger.ONE)));

    // out of int range
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("1b0000000100000000")).readInt());
  }

  @Test
  public void testFixedWidthIntegers() throws Exception {
    assertRoundTrip("1801", e -> e.writeInt8(1), CborDecoder::readInt8, 1);
    assertRoundTrip("3800", e -> e.writeInt8(-1), CborDecoder::readInt8, -1);
    assertRoundTrip("190001", e -> e.writeInt16(1), CborDecoder::readInt16, 1);
    assertRoundTrip("390001", e -> e.writeInt16(-2), CborDecoder::readInt16, -2);
    assertRoundTrip("1a00000005", e -> e.writeInt32(5), CborDecoder::readInt32, 5L);
    assertRoundTrip("3affffffff", e -> e.writeInt32(-4294967296L),
        CborDecoder::readInt32, -4294967296L);
    assertRoundTrip("1b0000000000000007", e -> e.writeInt64(7), CborDecoder::readInt64, 7L);
    assertRoundTrip("3b0000000000000000", e -> e.writeInt64(-1), CborDecoder::readInt64, -1L);

    assertRoundTrip("17", e -> e.writeSmallInt(23), CborDecoder::readSmallInt, 23);
    assertRoundTrip("37", e -> e.writeSmallInt(-24), CborDecoder::readSmallInt, -24);
    // values out of [-24, 23] are clamped
    Assert.assertEquals("17", encode(e -> e.writeSmallInt(100)));

    // the fixed-width readers reject other widths
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("01")).readInt8());
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("1801")).readInt16());
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("1801")).readSmallInt());
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("6161")).readLong());
  }

  @Test
  public void testBigIntegers() throws Exception {
    BigInteger two64 = BigInteger.ONE.shiftLeft(64);
    assertRoundTrip("c249010000000000000000", e -> e.writeBigInt(two64),
        CborDecoder::readBigInt, two64);
    BigInteger negTwo64Minus1 = two64.negate().subtract(BigInteger.ONE);
    assertRoundTrip("c349010000000000000000", e -> e.writeBigInt(negTwo64Minus1),
        CborDecoder::readBigInt, negTwo64Minus1);

    for (long v : new long[] {0, 1, 127, 128, 255, 256, -1, -2, -5, -128, -129, -256, -257}) {
      BigInteger bv = BigInteger.valueOf(v);
      Assert.assertEquals("value " + v, bv,
          new ByteArrayCborDecoder(encodeBytes(e -> e.writeBigInt(bv))).readBigInt());
    }

    // leading zero byte of BigInteger.toByteArray() is removed
    Assert.assertEquals("c241ff", encode(e -> e.writeBigInt(BigInteger.valueOf(255))));
    Assert.assertEquals("c341ff", encode(e -> e.writeBigInt(BigInteger.valueOf(-256))));

    assertRoundTrip("41ff", e -> e.writeUnwrappedBiguint(BigInteger.valueOf(255)),
        CborDecoder::readUnwrappedBigInt, BigInteger.valueOf(255));
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborEncoder().writeUnwrappedBiguint(BigInteger.valueOf(-1)));

    BigInteger[] bigInts = {BigInteger.ONE, BigInteger.valueOf(-300)};
    Assert.assertArrayEquals(bigInts,
        new ByteArrayCborDecoder(encodeBytes(e -> e.writeBigInts(bigInts))).readBigInts());

    // tag 1 is not a bignum tag
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("c10a")).readBigInt());
  }

  @Test
  public void testFloats() throws Exception {
    assertRoundTrip("fb3ff199999999999a", e -> e.writeDouble(1.1), CborDecoder::readDouble, 1.1);
    assertRoundTrip("fa47c35000", e -> e.writeFloat(100000.0f), CborDecoder::readFloat, 100000.0f);
    assertRoundTrip("fa7f800000", e -> e.writeFloat(Float.POSITIVE_INFINITY),
        CborDecoder::readFloat, Float.POSITIVE_INFINITY);

    float[] halfValues = {0.0f, -0.0f, 1.0f, 1.5f, 65504.0f, 5.960464477539063e-8f,
        0.00006103515625f, -4.0f, Float.POSITIVE_INFINITY, Float.NEGATIVE_INFINITY};
    String[] halfHexes = {"f90000", "f98000", "f93c00", "f93e00", "f97bff", "f90001",
        "f90400", "f9c400", "f97c00", "f9fc00"};
    for (int i = 0; i < halfValues.length; i++) {
      float v = halfValues[i];
      assertRoundTrip(halfHexes[i], e -> e.writeHalfPrecisionFloat(v),
          CborDecoder::readHalfPrecisionFloat, (double) v);
    }

    Assert.assertEquals("f97e00", encode(e -> e.writeHalfPrecisionFloat(Float.NaN)));
    Assert.assertTrue(Double.isNaN(
        new ByteArrayCborDecoder(Hex.decode("f97e00")).readHalfPrecisionFloat()));
    // too large for half precision: +/- infinity
    Assert.assertEquals("f97c00", encode(e -> e.writeHalfPrecisionFloat(1e6f)));
    // too small for half precision: +/- 0
    Assert.assertEquals("f90000", encode(e -> e.writeHalfPrecisionFloat(1e-10f)));
    // half precision subnormal
    Assert.assertEquals("f90200", encode(e -> e.writeHalfPrecisionFloat(3.0517578125e-5f)));
  }

  @Test
  public void testSimpleValues() throws Exception {
    assertRoundTrip("f4", e -> e.writeBoolean(false), CborDecoder::readBoolean, false);
    assertRoundTrip("f5", e -> e.writeBoolean(true), CborDecoder::readBoolean, true);
    assertRoundTrip("f8ff", e -> e.writeSimpleValue((byte) 0xff),
        CborDecoder::readSimpleValue, (byte) 0xff);

    Assert.assertEquals("f6", encode(CborEncoder::writeNull));
    Assert.assertEquals("f7", encode(CborEncoder::writeUndefined));
    for (CborDecoder d : decoders("f6f7")) {
      d.readNull();
      d.readUndefined();
    }

    // not a boolean
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("f6")).readBoolean());
  }

  @Test
  public void testStrings() throws Exception {
    String[] texts = {"", "a", "IETF", "\"\\", "ü", "水", "𐅑"};
    String[] hexes = {"60", "6161", "6449455446", "62225c", "62c3bc", "63e6b0b4", "64f0908591"};
    for (int i = 0; i < texts.length; i++) {
      String v = texts[i];
      assertRoundTrip(hexes[i], e -> e.writeTextString(v), CborDecoder::readTextString, v);
    }

    // long text string: 2-byte length
    String longText = "x".repeat(300);
    assertRoundTrip("79012c" + "78".repeat(300), e -> e.writeTextString(longText),
        CborDecoder::readTextString, longText);

    assertRoundTrip("40", e -> e.writeByteString(new byte[0]),
        CborDecoder::readByteString, new byte[0]);
    assertRoundTrip("4401020304", e -> e.writeByteString(new byte[] {1, 2, 3, 4}),
        CborDecoder::readByteString, new byte[] {1, 2, 3, 4});
    Assert.assertEquals("420203",
        encode(e -> e.writeByteString(new byte[] {1, 2, 3, 4}, 1, 2)));

    // null strings
    Assert.assertEquals("f6", encode(e -> e.writeTextString(null)));
    Assert.assertNull(new ByteArrayCborDecoder(Hex.decode("f6")).readByteString());

    String[] strs = {"a", "bc"};
    Assert.assertEquals("8261616262 63".replace(" ", ""), encode(e -> e.writeTextStrings(strs)));
    for (CborDecoder d : decoders(encode(e -> e.writeTextStrings(strs)))) {
      Assert.assertArrayEquals(strs, d.readTextStrings());
    }

    byte[][] bytesArr = {{1}, {2, 3}};
    for (CborDecoder d : decoders(encode(e -> e.writeByteStrings(bytesArr)))) {
      byte[][] decoded = d.readByteStrings();
      Assert.assertEquals(2, decoded.length);
      Assert.assertArrayEquals(bytesArr[1], decoded[1]);
    }

    // string lengths
    for (CborDecoder d : decoders("6449455446")) {
      Assert.assertEquals(4, d.readTextStringLength());
    }
    for (CborDecoder d : decoders("4401020304")) {
      Assert.assertEquals(4, d.readByteStringLength());
    }
  }

  @Test
  public void testIndefiniteLength() throws Exception {
    Assert.assertEquals("9f018202039f0405ffff", encode(e -> {
      e.writeArrayStart().writeInt(1);
      e.writeArrayStart(2).writeInt(2).writeInt(3);
      e.writeArrayStart().writeInt(4).writeInt(5).writeBreak();
      e.writeBreak();
    }));

    Assert.assertEquals("bf6161016162820203ff", encode(e -> {
      e.writeMapStart().writeTextString("a").writeInt(1);
      e.writeTextString("b").writeArrayStart(2).writeInt(2).writeInt(3);
      e.writeBreak();
    }));

    Assert.assertEquals("5f42010243030405ff", encode(e -> {
      e.writeByteStringStart().writeByteString(new byte[] {1, 2})
          .writeByteString(new byte[] {3, 4, 5}).writeBreak();
    }));

    Assert.assertEquals("7f657374726561646d696e67ff", encode(e -> {
      e.writeTextStringStart().writeTextString("strea").writeTextString("ming").writeBreak();
    }));

    for (CborDecoder d : decoders("9f01ff")) {
      Assert.assertEquals(-1, d.readArrayLength());
      Assert.assertEquals(1, d.readInt());
      Assert.assertTrue(d.skipBreak());
    }

    // the helpers do not support indefinite lengths
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("9f01ff")).readNullOrArrayLength());
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("bfff")).readNullOrMapLength());
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("5f40ff")).readByteString());
  }

  @Test
  public void testArraysAndMaps() throws Exception {
    Assert.assertEquals("80", encode(e -> e.writeArrayStart(0)));
    Assert.assertEquals("a0", encode(e -> e.writeMapStart(0)));
    Assert.assertEquals("83010203", encode(e -> e.writeInts(1, 2, 3)));
    Assert.assertEquals("83010203", encode(e -> e.writeInts(List.of(1, 2, 3))));
    Assert.assertEquals("83010203", encode(e -> e.writeLongs(1, 2, 3)));
    Assert.assertEquals("83010203", encode(e -> e.writeLongs(List.of(1L, 2L, 3L))));
    Assert.assertEquals("a201020304", encode(e -> e.writeMapStart(2)
        .writeInt(1).writeInt(2).writeInt(3).writeInt(4)));

    String hex = "83010203";
    for (CborDecoder d : decoders(hex)) {
      Assert.assertArrayEquals(new int[] {1, 2, 3}, d.readInts());
    }
    for (CborDecoder d : decoders(hex)) {
      Assert.assertArrayEquals(new long[] {1, 2, 3}, d.readLongs());
    }
    for (CborDecoder d : decoders(hex)) {
      Assert.assertEquals(List.of(1, 2, 3), d.readIntList());
    }
    for (CborDecoder d : decoders(hex)) {
      Assert.assertEquals(List.of(1L, 2L, 3L), d.readLongList());
    }
    for (CborDecoder d : decoders(hex)) {
      d.readArrayLength(3);
    }
    for (CborDecoder d : decoders(hex)) {
      Assert.assertFalse(d.readNullOrArrayLength(3));
    }
    for (CborDecoder d : decoders("a201020304")) {
      Assert.assertEquals(Integer.valueOf(2), d.readNullOrMapLength());
    }

    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode(hex)).readArrayLength(2));
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode(hex)).readNullOrArrayLength(2));
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("01")).readNullOrArrayLength());
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("01")).readNullOrMapLength());
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("f6")).readArrayLength(1));
    Assert.assertThrows(IllegalArgumentException.class,
        () -> new ByteArrayCborEncoder().writeArrayStart(-1));
    Assert.assertThrows(IllegalArgumentException.class,
        () -> new ByteArrayCborEncoder().writeMapStart(-1));
  }

  @Test
  public void testNullableHelpers() throws Exception {
    String nulls = "f6".repeat(13);
    Assert.assertEquals(nulls, encode(e -> {
      e.writeLongObj(null).writeIntObj(null).writeBooleanObj(null).writeEnumObj(null);
      e.writeInstant(null).writeBigInt(null).writeUnwrappedBiguint(null);
      e.writeUnwrappedTime(null).writeTextStrings((String[]) null);
      e.writeByteStrings((byte[][]) null).writeBigInts((BigInteger[]) null);
      e.writeLongs((long[]) null).writeInts((int[]) null);
    }));

    for (CborDecoder d : decoders(nulls)) {
      Assert.assertNull(d.readLongObj());
      Assert.assertNull(d.readIntObj());
      Assert.assertNull(d.readBooleanObj());
      Assert.assertNull(d.readTagObj());
      Assert.assertNull(d.readInstant());
      Assert.assertNull(d.readBigInt());
      Assert.assertNull(d.readUnwrappedBigInt());
      Assert.assertNull(d.readUnwrappedInstant());
      Assert.assertNull(d.readTextStrings());
      Assert.assertNull(d.readByteStrings());
      Assert.assertNull(d.readBigInts());
      Assert.assertNull(d.readLongs());
      Assert.assertNull(d.readInts());
    }

    String hex = encode(e -> e.writeLongObj(5L).writeIntObj(-6).writeBooleanObj(true)
        .writeEnumObj(Thread.State.NEW).writeTag(24).writeInt(0));
    for (CborDecoder d : decoders(hex)) {
      Assert.assertEquals(Long.valueOf(5), d.readLongObj());
      Assert.assertEquals(Integer.valueOf(-6), d.readIntObj());
      Assert.assertEquals(Boolean.TRUE, d.readBooleanObj());
      Assert.assertEquals("NEW", d.readTextString());
      Assert.assertEquals(Long.valueOf(24), d.readTagObj());
      Assert.assertEquals(0, d.readInt());
    }

    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("6161")).readLongObj());
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("6161")).readIntObj());
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("6161")).readBooleanObj());
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("6161")).readTagObj());
  }

  @Test
  public void testTagsAndTime() throws Exception {
    Instant time = Instant.ofEpochSecond(1363896240);
    assertRoundTrip("c11a514b67b0", e -> e.writeInstant(time), CborDecoder::readInstant, time);
    assertRoundTrip("1a514b67b0", e -> e.writeUnwrappedTime(time),
        CborDecoder::readUnwrappedInstant, time);

    // tag 0: RFC 3339 date/time string
    String tag0 = "c074323031332d30332d32315432303a30343a30305a"; // 2013-03-21T20:04:00Z
    for (CborDecoder d : decoders(tag0)) {
      Assert.assertEquals(time, d.readInstant());
    }

    Assert.assertEquals("d82076687474703a2f2f7777772e6578616d706c652e636f6d",
        encode(e -> e.writeTag(32).writeTextString("http://www.example.com")));
    for (CborDecoder d : decoders("d82076687474703a2f2f7777772e6578616d706c652e636f6d")) {
      d.readTag(32);
      Assert.assertEquals("http://www.example.com", d.readTextString());
    }

    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("d8200a")).readTag(33));
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("c20a")).readInstant());
    // tag 0 with an invalid date/time
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("c0626162")).readInstant());
    Assert.assertThrows(IllegalArgumentException.class,
        () -> new ByteArrayCborEncoder().writeTag(-1));
  }

  @Test
  public void testParseRfc3339Timestamp() {
    Instant expected = Instant.parse("2013-03-21T20:04:00Z");
    Assert.assertEquals(expected, CborDecoder.parseRFC3339Timestamp("2013-03-21T20:04:00Z"));
    Assert.assertEquals(expected,
        CborDecoder.parseRFC3339Timestamp("2013-03-21T22:04:00+02:00"));
    Assert.assertEquals(expected,
        CborDecoder.parseRFC3339Timestamp("2013-03-22T06:04:00+10:00"));
    Assert.assertEquals(expected,
        CborDecoder.parseRFC3339Timestamp("2013-03-21T14:34:00-05:30"));
    Assert.assertEquals(expected.plusMillis(990),
        CborDecoder.parseRFC3339Timestamp("2013-03-21T23:04:00.99+03:00"));
    Assert.assertThrows(java.time.format.DateTimeParseException.class,
        () -> CborDecoder.parseRFC3339Timestamp("2013-03-21T20:04:00"));
  }

  @Test
  public void testAlternatives() throws Exception {
    // writeAlternative() writes only the tag (and for alternatives >= 128 the array header and
    // the alternative number); the caller writes the value afterwards, here null (f6).
    int[] alternatives = {0, 6, 7, 127, 128, 1000};
    String[] hexes = {"d879", "d87f", "d90500", "d90578", "d8658200", "d86582190368"};
    for (int i = 0; i < alternatives.length; i++) {
      int alt = alternatives[i];
      String hex = encode(e -> e.writeAlternative(alt).writeNull());
      Assert.assertEquals(hexes[i] + "f6", hex);
      for (CborDecoder d : decoders(hex)) {
        Assert.assertEquals(alt, d.readAlternative());
        d.readNull();
      }
    }

    Assert.assertThrows(IllegalArgumentException.class,
        () -> new ByteArrayCborEncoder().writeAlternative(-1));
    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborDecoder(Hex.decode("d880f6")).readAlternative());
  }

  @Test
  public void testWriteAnyObject() throws Exception {
    Map<Object, Object> map = new LinkedHashMap<>();
    map.put("a", 1);
    map.put("b", List.of(2, 3));

    Assert.assertEquals("a26161016162820203", encode(e -> e.writeAnyObject(map)));
    Assert.assertEquals("8401020304", encode(
        e -> e.writeAnyObject(new Object[] {(byte) 1, (short) 2, 3, 4L})));
    Assert.assertEquals("83f6f54101", encode(
        e -> e.writeAnyObject(Arrays.asList(null, true, new byte[] {1}))));

    Assert.assertThrows(CodecException.class,
        () -> new ByteArrayCborEncoder().writeAnyObject(1.5));

    for (CborDecoder d : decoders("c11a514b67b0")) {
      Object obj = d.readNext();
      Assert.assertTrue(obj instanceof CborTaggedObject);
    }
  }

  @Test
  public void testStreamEncoder() throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (StreamCborEncoder encoder = new StreamCborEncoder(out)) {
      encoder.writeArrayStart(3).writeTextString("IETF").writeLong(-1000)
          .writeByteString(new byte[] {1, 2});
    }
    Assert.assertEquals("836449455446" + "3903e7" + "420102", Hex.encode(out.toByteArray()));
  }

  @Test
  public void testTruncatedInput() {
    for (String hex : new String[] {"19", "1a0000", "1b00000000", "6449", "4401", "fb3ff1"}) {
      for (CborDecoder d : decoders(hex)) {
        Assert.assertThrows(hex, Exception.class, d::readNext);
      }
    }
  }

  private static <T> void assertRoundTrip(
      String expectedHex, Writer writer, Reader<T> reader, T expectedValue) throws Exception {
    String hex = encode(writer);
    Assert.assertEquals(expectedHex, hex);

    for (CborDecoder decoder : decoders(hex)) {
      T value = reader.read(decoder);
      if (expectedValue instanceof byte[]) {
        Assert.assertArrayEquals((byte[]) expectedValue, (byte[]) value);
      } else {
        Assert.assertEquals(hex, expectedValue, value);
      }
      Assert.assertEquals(hex.length() / 2, decoder.streamOffset());
    }
  }

  private static String encode(Writer writer) throws Exception {
    return Hex.encode(encodeBytes(writer));
  }

  private static byte[] encodeBytes(Writer writer) throws Exception {
    try (ByteArrayCborEncoder encoder = new ByteArrayCborEncoder()) {
      writer.write(encoder);
      return encoder.toByteArray();
    }
  }

  private static CborDecoder[] decoders(String hex) {
    byte[] encoded = Hex.decode(hex);
    return new CborDecoder[] {new ByteArrayCborDecoder(encoded),
        new StreamCborDecoder(new ByteArrayInputStream(encoded))};
  }

}
