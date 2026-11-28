// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.codec.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.util.XiArrays;

import java.util.List;

/**
 * XiArrays test.
 *
 * @author Lijun Liao (xipki)
 */
public class XiArraysTest {

  @Test
  public void testListConversions() {
    Assert.assertArrayEquals(new long[] {1, 2}, XiArrays.toLongArray(List.of(1L, 2L)));
    Assert.assertArrayEquals(new int[] {1, 2}, XiArrays.toIntArray(List.of(1, 2)));
    Assert.assertEquals(List.of(1L, 2L), XiArrays.toLongList(new long[] {1, 2}));
    Assert.assertEquals(List.of(1, 2), XiArrays.toIntList(new int[] {1, 2}));
  }

  @Test
  public void testConstantTimeAreEqual() {
    byte[] a = {1, 2, 3};
    Assert.assertTrue(XiArrays.constantTimeAreEqual(a, a));
    Assert.assertTrue(XiArrays.constantTimeAreEqual(a, new byte[] {1, 2, 3}));
    Assert.assertFalse(XiArrays.constantTimeAreEqual(a, new byte[] {1, 2, 4}));
    Assert.assertFalse(XiArrays.constantTimeAreEqual(a, new byte[] {1, 2}));
    Assert.assertFalse(XiArrays.constantTimeAreEqual(a, new byte[] {1, 2, 3, 0}));
    Assert.assertFalse(XiArrays.constantTimeAreEqual(null, a));
    Assert.assertFalse(XiArrays.constantTimeAreEqual(a, null));
    Assert.assertTrue(XiArrays.constantTimeAreEqual(new byte[0], new byte[0]));
  }

  @Test
  public void testCloneConcatenateClear() {
    Assert.assertNull(XiArrays.clone(null));
    byte[] a = {1, 2};
    byte[] c = XiArrays.clone(a);
    Assert.assertNotSame(a, c);
    Assert.assertArrayEquals(a, c);

    Assert.assertArrayEquals(new byte[] {1, 2, 3},
        XiArrays.concatenate(new byte[] {1}, new byte[0], new byte[] {2, 3}));
    Assert.assertArrayEquals(new byte[0], XiArrays.concatenate());

    XiArrays.clear(c);
    Assert.assertArrayEquals(new byte[2], c);
    XiArrays.clear((byte[]) null);

    char[] chars = {'a', 'b'};
    XiArrays.clear(chars);
    Assert.assertArrayEquals(new char[] {' ', ' '}, chars);
    XiArrays.clear((char[]) null);
  }

  @Test
  public void testGetIndex() {
    byte[] data = {1, 2, 3, 2, 3};
    Assert.assertEquals(1, XiArrays.getIndex(data, new byte[] {2, 3}));
    Assert.assertEquals(0, XiArrays.getIndex(data, new byte[] {1}));
    Assert.assertEquals(2, XiArrays.getIndex(data, new byte[] {3, 2}));
    Assert.assertEquals(1, XiArrays.getIndex(data, new byte[] {2, 3, 2, 3}));
    Assert.assertEquals(-1, XiArrays.getIndex(data, new byte[] {3, 1}));
    Assert.assertEquals(-1, XiArrays.getIndex(new byte[] {1}, new byte[] {1, 2}));
    Assert.assertEquals(0, XiArrays.getIndex(data, new byte[0]));
  }

}
