// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.codec.test;

import org.junit.Assert;
import org.junit.Test;
import org.junit.function.ThrowingRunnable;
import org.xipki.codec.asn1.Asn1IA5String;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.asn1.Asn1PrintableString;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1Set;
import org.xipki.codec.asn1.Asn1Utf8String;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Dictionary;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Args test.
 *
 * @author Lijun Liao (xipki)
 */
public class ArgsTest {

  @Test
  public void testBlank() {
    Assert.assertTrue(Args.isBlank(null));
    Assert.assertTrue(Args.isBlank(""));
    Assert.assertFalse(Args.isBlank("a"));

    Assert.assertFalse(Args.isNotBlank(null));
    Assert.assertFalse(Args.isNotBlank(""));
    Assert.assertTrue(Args.isNotBlank("a"));
  }

  @Test
  public void testIsAllZerosAndNumber() {
    Assert.assertFalse(Args.isAllZeros(new byte[0]));
    Assert.assertTrue(Args.isAllZeros(new byte[3]));
    Assert.assertFalse(Args.isAllZeros(new byte[] {0, 1}));

    Assert.assertTrue(Args.isNumber("-123"));
    Assert.assertFalse(Args.isNumber("12a"));
    Assert.assertTrue(Args.isNumber("ff", 16));
    Assert.assertFalse(Args.isNumber("fg", 16));
  }

  @Test
  public void testNumericRanges() {
    Assert.assertEquals(1, Args.positive(1, "n"));
    Assert.assertEquals(1L, Args.positive(1L, "n"));
    Assert.assertEquals(BigInteger.ONE, Args.positive(BigInteger.ONE, "n"));
    Asn1Integer one = new Asn1Integer(1);
    Assert.assertSame(one, Args.positive(one, "n"));
    assertIae(() -> Args.positive(0, "n"));
    assertIae(() -> Args.positive(0L, "n"));
    assertIae(() -> Args.positive(BigInteger.ZERO, "n"));
    assertIae(() -> Args.positive(new Asn1Integer(0), "n"));

    Assert.assertEquals(0, Args.notNegative(0, "n"));
    Assert.assertEquals(0L, Args.notNegative(0L, "n"));
    Assert.assertEquals(BigInteger.ZERO, Args.notNegative(BigInteger.ZERO, "n"));
    Asn1Integer zero = new Asn1Integer(0);
    Assert.assertSame(zero, Args.notNegative(zero, "n"));
    assertIae(() -> Args.notNegative(-1, "n"));
    assertIae(() -> Args.notNegative(-1L, "n"));
    assertIae(() -> Args.notNegative(BigInteger.valueOf(-1), "n"));
    assertIae(() -> Args.notNegative(new Asn1Integer(-1), "n"));

    Assert.assertEquals((byte) 3, Args.equals((byte) 3, "n", (byte) 3));
    Assert.assertEquals(3, Args.equals(3, "n", 3));
    Assert.assertEquals(3L, Args.equals(3L, "n", 3L));
    assertIae(() -> Args.equals((byte) 3, "n", (byte) 4));
    assertIae(() -> Args.equals(3, "n", 4));
    assertIae(() -> Args.equals(3L, "n", 4L));

    Assert.assertEquals(5, Args.min(5, "n", 5));
    Assert.assertEquals(5L, Args.min(5L, "n", 5L));
    assertIae(() -> Args.min(4, "n", 5));
    assertIae(() -> Args.min(4L, "n", 5L));

    Assert.assertEquals(5, Args.max(5, "n", 5));
    Assert.assertEquals(5L, Args.max(5L, "n", 5L));
    assertIae(() -> Args.max(6, "n", 5));
    assertIae(() -> Args.max(6L, "n", 5L));

    Assert.assertEquals(2, Args.range(2, "n", 1, 3));
    Assert.assertEquals(2L, Args.range(2L, "n", 1L, 3L));
    Asn1Integer two = new Asn1Integer(2);
    Assert.assertSame(two, Args.range(two, "n", 1, 3));
    assertIae(() -> Args.range(0, "n", 1, 3));
    assertIae(() -> Args.range(4, "n", 1, 3));
    assertIae(() -> Args.range(4L, "n", 1L, 3L));
    assertIae(() -> Args.range(new Asn1Integer(4), "n", 1, 3));

    Assert.assertEquals(2, Args.among(2, "n", 1, 2));
    Assert.assertEquals(2L, Args.among(2L, "n", 1L, 2L));
    assertIae(() -> Args.among(3, "n", 1, 2));
    assertIae(() -> Args.among(3L, "n", 1L, 2L));
  }

  @Test
  public void testLengths() {
    byte[] bytes = {1, 2};
    Assert.assertSame(bytes, Args.fixedLen(bytes, "b", 2));
    assertIae(() -> Args.fixedLen(bytes, "b", 3));
    Assert.assertThrows(NullPointerException.class, () -> Args.fixedLen((byte[]) null, "b", 3));
    Assert.assertSame(bytes, Args.variableLen(bytes, "b", 1, 2));
    assertIae(() -> Args.variableLen(bytes, "b", 3, 4));

    Asn1OctetString octets = new Asn1OctetString(bytes);
    Assert.assertSame(octets, Args.fixedLen(octets, "o", 2));
    assertIae(() -> Args.fixedLen(octets, "o", 3));
    Assert.assertSame(octets, Args.variableLen(octets, "o", 1, 2));
    assertIae(() -> Args.variableLen(octets, "o", 3, 4));
    Assert.assertSame(octets, Args.notEmpty(octets, "o"));
    Assert.assertSame(octets, Args.notEmptyBytes(octets, "o"));
    assertIae(() -> Args.notEmpty(new Asn1OctetString(new byte[0]), "o"));
    assertIae(() -> Args.notEmptyBytes(new Asn1OctetString(new byte[0]), "o"));

    Assert.assertEquals("abc", Args.lengthRange("abc", "s", 1, 3));
    assertIae(() -> Args.lengthRange("abcd", "s", 1, 3));
    Asn1Utf8String utf8 = new Asn1Utf8String("abc");
    Assert.assertSame(utf8, Args.lengthRange(utf8, "s", 3, 3));
    assertIae(() -> Args.lengthRange(utf8, "s", 4, 5));
    Asn1PrintableString printable = new Asn1PrintableString("abc");
    Assert.assertSame(printable, Args.lengthRange(printable, "s", 3, 3));
    assertIae(() -> Args.lengthRange(printable, "s", 4, 5));
    Asn1IA5String ia5 = new Asn1IA5String("abc");
    Assert.assertSame(ia5, Args.lengthRange(ia5, "s", 3, 3));
    assertIae(() -> Args.lengthRange(ia5, "s", 4, 5));
  }

  @Test
  public void testNotNullAndNotBlank() {
    Assert.assertEquals("a", Args.notNull("a", "s"));
    NullPointerException ex = Assert.assertThrows(NullPointerException.class,
        () -> Args.notNull(null, "s"));
    Assert.assertEquals("s may not be null", ex.getMessage());

    Assert.assertEquals("a", Args.notBlank("a", "s"));
    assertIae(() -> Args.notBlank("", "s"));
    Assert.assertThrows(NullPointerException.class, () -> Args.notBlank(null, "s"));

    Assert.assertEquals("abc", Args.toNonBlankLower("AbC", "s"));
    assertIae(() -> Args.toNonBlankLower("", "s"));

    Args.exactOne("a", "x", null, "y");
    Args.exactOne(null, "x", "b", "y");
    assertIae(() -> Args.exactOne(null, "x", null, "y"));
    assertIae(() -> Args.exactOne("a", "x", "b", "y"));
  }

  @Test
  public void testCollections() {
    List<String> list = List.of("a");
    Assert.assertSame(list, Args.notEmpty(list, "l"));
    assertIae(() -> Args.notEmpty(Collections.<String>emptyList(), "l"));
    Set<String> set = Set.of("a");
    Assert.assertSame(set, Args.notEmpty(set, "s"));
    assertIae(() -> Args.notEmpty(Collections.<String>emptySet(), "s"));
    Collection<String> col = set;
    Assert.assertSame(col, Args.notEmpty(col, "c"));
    Map<String, String> map = Map.of("a", "b");
    Assert.assertSame(map, Args.notEmpty(map, "m"));
    assertIae(() -> Args.notEmpty(Collections.<String, String>emptyMap(), "m"));
    // Hashtable is both a Map and a Dictionary
    Dictionary<String, String> dict = new Hashtable<>(map);
    Assert.assertSame(dict, Args.notEmpty(dict, "d"));
    assertIae(() -> Args.notEmpty((Dictionary<String, String>) new Hashtable<String, String>(),
        "d"));

    List<String> withNull = Arrays.asList("a", null);
    Assert.assertSame(list, Args.noNullElements(list, "l"));
    assertIae(() -> Args.noNullElements(withNull, "l"));
    Assert.assertSame(list, Args.notEmptyAndNoNullElements(list, "l"));
    assertIae(() -> Args.notEmptyAndNoNullElements(withNull, "l"));
  }

  @Test
  public void testArrays() {
    Assert.assertEquals(1, Args.notEmpty(new byte[1], "b").length);
    assertIae(() -> Args.notEmpty(new byte[0], "b"));
    Assert.assertEquals(1, Args.notEmpty(new int[1], "i").length);
    assertIae(() -> Args.notEmpty(new int[0], "i"));
    Assert.assertEquals(1, Args.notEmpty(new long[1], "l").length);
    assertIae(() -> Args.notEmpty(new long[0], "l"));
    Assert.assertEquals(1, Args.notEmptyBytes(new byte[1], "b").length);
    assertIae(() -> Args.notEmptyBytes(new byte[0], "b"));

    String[] arr = {"a", "b"};
    String[] withNull = {"a", null};
    Assert.assertSame(arr, Args.notEmpty(arr, "a"));
    assertIae(() -> Args.notEmpty(new String[0], "a"));
    assertIae(() -> Args.notEmpty(withNull, "a"));
    Assert.assertSame(arr, Args.noNullElements(arr, "a"));
    assertIae(() -> Args.noNullElements(withNull, "a"));
    Assert.assertSame(arr, Args.notEmptyAndNoNullElements(arr, "a"));

    Assert.assertEquals(List.of("a", "b"), Args.noNullElements2(arr, "a"));
    Assert.assertEquals(List.of(), Args.noNullElements2(null, "a"));
    Assert.assertEquals(List.of(), Args.noNullElements2(new String[0], "a"));
    assertIae(() -> Args.noNullElements2(withNull, "a"));
    Assert.assertEquals(List.of("a", "b"), Args.notEmptyAndNoNullElements2(arr, "a"));
    assertIae(() -> Args.notEmptyAndNoNullElements2(new String[0], "a"));
  }

  @Test
  public void testAsn1SequenceAndSetSizes() throws Exception {
    Asn1Sequence seq = new Asn1Sequence(List.of(new Asn1Integer(1), new Asn1Integer(2)));
    Assert.assertEquals(2, Args.sequenceSizeRange(seq, "s", 1, 2));
    Assert.assertEquals(2, Args.sequenceSizeEquals(seq, "s", 2));
    Assert.assertEquals(2, Args.sequenceSizeMin(seq, "s", 2));
    Assert.assertThrows(CodecException.class, () -> Args.sequenceSizeRange(seq, "s", 3, 4));
    Assert.assertThrows(CodecException.class, () -> Args.sequenceSizeEquals(seq, "s", 3));
    Assert.assertThrows(CodecException.class, () -> Args.sequenceSizeMin(seq, "s", 3));

    Asn1Set set = new Asn1Set(List.of(new Asn1Integer(1)));
    Assert.assertEquals(1, Args.setSizeMin(set, "s", 1));
    Assert.assertThrows(CodecException.class, () -> Args.setSizeMin(set, "s", 2));
  }

  private static void assertIae(ThrowingRunnable runnable) {
    Assert.assertThrows(IllegalArgumentException.class, runnable);
  }

}
