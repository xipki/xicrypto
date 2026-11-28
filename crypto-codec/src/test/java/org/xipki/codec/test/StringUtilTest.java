// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.codec.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.util.StringUtil;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

/**
 * StringUtil test.
 *
 * @author Lijun Liao (xipki)
 */
public class StringUtilTest {

  @Test
  public void testResolveVariables() {
    String propName = "xipki.codec.test.StringUtilTest";
    System.setProperty(propName, "VALUE");
    try {
      Assert.assertEquals("no variables", StringUtil.resolveVariables("no variables"));
      Assert.assertEquals("VALUE", StringUtil.resolveVariables("${sys:" + propName + "}"));
      Assert.assertEquals("a-VALUE-b-VALUE",
          StringUtil.resolveVariables("a-${sys:" + propName + "}-b-${SYS:" + propName + "}"));
      // undefined variables are kept
      Assert.assertEquals("x${sys:undefined.prop.xyz}y",
          StringUtil.resolveVariables("x${sys:undefined.prop.xyz}y"));
      Assert.assertEquals("${env:UNDEFINED_ENV_XYZ_123}",
          StringUtil.resolveVariables("${env:UNDEFINED_ENV_XYZ_123}"));
      // unclosed variable
      Assert.assertEquals("${sys:" + propName, StringUtil.resolveVariables("${sys:" + propName));

      String path = System.getenv("PATH");
      if (path != null) {
        Assert.assertEquals("<" + path + ">", StringUtil.resolveVariables("<${env:PATH}>"));
      }
    } finally {
      System.clearProperty(propName);
    }
  }

  @Test
  public void testSplit() {
    Assert.assertNull(StringUtil.split(null, ","));
    Assert.assertEquals(List.of(), StringUtil.split("", ","));
    Assert.assertEquals(List.of("a", "b", "c"), StringUtil.split("a,b,,c", ","));
    // every character of delim is a delimiter
    Assert.assertEquals(List.of("a", "b", "c"), StringUtil.split("a b,c", ", "));

    Assert.assertNull(StringUtil.splitAsSet(null, ","));
    Assert.assertEquals(Set.of("a", "b"), StringUtil.splitAsSet("a,b,a", ","));
    Assert.assertNull(StringUtil.splitAsArray(null, ","));
    Assert.assertArrayEquals(new String[] {"a", "b"}, StringUtil.splitAsArray("a:b", ":"));

    Assert.assertNull(StringUtil.collectionAsString(null, ","));
    Assert.assertEquals("", StringUtil.collectionAsString(List.of(), ","));
    Assert.assertEquals("a, b", StringUtil.collectionAsString(List.of("a", "b"), ", "));
  }

  @Test
  public void testComparisons() {
    Assert.assertTrue(StringUtil.isBlank(""));
    Assert.assertTrue(StringUtil.isNotBlank("a"));

    Assert.assertTrue(StringUtil.startsWithIgnoreCase("HelloWorld", "hello"));
    Assert.assertFalse(StringUtil.startsWithIgnoreCase("Hel", "hello"));
    Assert.assertTrue(StringUtil.startsWithIgnoreCase("xxHELLO", "hello", 2));
    Assert.assertFalse(StringUtil.startsWithIgnoreCase("xxHELLO", "hello", 3));

    Assert.assertTrue(StringUtil.orEqualsIgnoreCase("B", "a", "b"));
    Assert.assertFalse(StringUtil.orEqualsIgnoreCase("c", "a", "b"));
    Assert.assertFalse(StringUtil.orEqualsIgnoreCase(null, "a"));

    Assert.assertTrue(StringUtil.isNumber("10"));
    Assert.assertFalse(StringUtil.isNumber("0x10"));
    Assert.assertTrue(StringUtil.isNumber("1f", 16));
  }

  @Test
  public void testFormat() {
    Assert.assertEquals("  abc", StringUtil.formatText("abc", 5));
    Assert.assertEquals("abcdef", StringUtil.formatText("abcdef", 5));

    Assert.assertEquals("0", StringUtil.formatAccount(0, 0));
    Assert.assertEquals("999", StringUtil.formatAccount(999, 0));
    Assert.assertEquals("1,000", StringUtil.formatAccount(1000, 0));
    Assert.assertEquals("123,456", StringUtil.formatAccount(123456, 0));
    Assert.assertEquals("1,234,567", StringUtil.formatAccount(1234567, 0));
    Assert.assertEquals("   1,234,567", StringUtil.formatAccount(1234567, true));
    Assert.assertEquals("1,234,567", StringUtil.formatAccount(1234567, false));

    Assert.assertEquals("00:05", StringUtil.formatTime(5, 0));
    Assert.assertEquals("01:05", StringUtil.formatTime(65, 0));
    Assert.assertEquals("10:00", StringUtil.formatTime(600, 0));
    Assert.assertEquals("1:02:05", StringUtil.formatTime(3725, 0));
    Assert.assertEquals("     1:02:05", StringUtil.formatTime(3725, true));
    Assert.assertEquals("1:02:05", StringUtil.formatTime(3725, false));
  }

  @Test
  public void testConcat() {
    Assert.assertArrayEquals("abcde".toCharArray(),
        StringUtil.merge(new char[][] {"ab".toCharArray(), new char[0], "cde".toCharArray()}));
    Assert.assertEquals("abc", StringUtil.concat("a", "b", "c"));
    Assert.assertEquals("nullbnull", StringUtil.concat(null, "b", null));
    Assert.assertEquals("a1true", StringUtil.concatObjects("a", 1, true));
    Assert.assertEquals("a1null", StringUtil.concatObjectsCap(10, "a", 1, null));
  }

  @Test
  public void testConversions() {
    Assert.assertNull(StringUtil.toUtf8Bytes(null));
    Assert.assertArrayEquals(new byte[] {(byte) 0xc3, (byte) 0xbc},
        StringUtil.toUtf8Bytes("ü"));
    Assert.assertEquals("ü", StringUtil.toUtf8String(new byte[] {(byte) 0xc3, (byte) 0xbc}));

    Assert.assertEquals(BigInteger.valueOf(255), StringUtil.toBigInt(" 0xff "));
    Assert.assertEquals(BigInteger.valueOf(255), StringUtil.toBigInt("0XFF"));
    Assert.assertEquals(BigInteger.valueOf(10), StringUtil.toBigInt("10"));
    Assert.assertEquals(BigInteger.valueOf(16), StringUtil.toBigInt("10", true));
    Assert.assertThrows(NumberFormatException.class, () -> StringUtil.toBigInt("0x"));

    Assert.assertEquals(255L, StringUtil.toLong(" 0xff "));
    Assert.assertEquals(10L, StringUtil.toLong("10"));
    Assert.assertEquals(16L, StringUtil.toLong("10", true));
    Assert.assertThrows(NumberFormatException.class, () -> StringUtil.toLong("0X"));
    Assert.assertThrows(NumberFormatException.class, () -> StringUtil.toLong("abc"));

    Assert.assertNull(StringUtil.lowercase((String) null));
    Assert.assertEquals("abc", StringUtil.lowercase("AbC"));
    Assert.assertNull(StringUtil.lowercase((List<String>) null));
    Assert.assertEquals(Arrays.asList("a", null), StringUtil.lowercase(Arrays.asList("A", null)));
  }

  @Test
  public void testBundleVersion() {
    // not running inside a jar with a manifest: must not throw.
    StringUtil.getBundleVersion(StringUtil.class);
    StringUtil.getBundleNameVersion(StringUtil.class);
  }

}
