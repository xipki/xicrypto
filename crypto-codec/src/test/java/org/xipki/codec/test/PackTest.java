// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.codec.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.util.Pack;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Pack test, compared with {@link ByteBuffer}.
 *
 * @author Lijun Liao (xipki)
 */
public class PackTest {

  private static final int[] INTS = {0, 1, -1, 0x7f, 0x80, 0xff, 0x100, 0x12345678,
      Integer.MAX_VALUE, Integer.MIN_VALUE, 0x80000001, 0xfedcba98};

  private static final long[] LONGS = {0, 1, -1, 0xff, 0x80, 0xffffffffL, 0x100000000L,
      0x0123456789abcdefL, Long.MAX_VALUE, Long.MIN_VALUE, 0xfedcba9876543210L};

  @Test
  public void testBigEndianInt() {
    for (int n : INTS) {
      byte[] expected = ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(n).array();
      Assert.assertArrayEquals(expected, Pack.intToBigEndian(n));

      byte[] buf = new byte[7];
      Pack.intToBigEndian(n, buf, 2);
      Assert.assertArrayEquals(expected, slice(buf, 2, 4));
      Assert.assertEquals(0, buf[0] | buf[1] | buf[6]);

      Assert.assertEquals(n, Pack.bigEndianToInt(buf, 2));
      Assert.assertEquals(n, Pack.parseInt(buf, 2));
    }
  }

  @Test
  public void testBigEndianIntArray() {
    byte[] buf = new byte[1 + 4 * INTS.length];
    Pack.intToBigEndian(INTS, buf, 1);
    ByteBuffer bb = ByteBuffer.wrap(buf, 1, buf.length - 1).order(ByteOrder.BIG_ENDIAN);
    for (int n : INTS) {
      Assert.assertEquals(n, bb.getInt());
    }
  }

  @Test
  public void testBigEndianLong() {
    for (long n : LONGS) {
      byte[] expected = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(n).array();
      Assert.assertArrayEquals(expected, Pack.longToBigEndian(n));

      byte[] buf = new byte[11];
      Pack.longToBigEndian(n, buf, 3);
      Assert.assertArrayEquals(expected, slice(buf, 3, 8));
      Assert.assertEquals(n, Pack.bigEndianToLong(buf, 3));
    }
  }

  @Test
  public void testLittleEndianInt() {
    for (int n : INTS) {
      byte[] expected = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(n).array();
      byte[] buf = new byte[5];
      Pack.intToLittleEndian(n, buf, 1);
      Assert.assertArrayEquals(expected, slice(buf, 1, 4));
      Assert.assertEquals(n, Pack.littleEndianToInt(buf, 1));
    }
  }

  @Test
  public void testLittleEndianLong() {
    for (long n : LONGS) {
      byte[] expected = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(n).array();
      Assert.assertArrayEquals(expected, Pack.longToLittleEndian(n));

      byte[] buf = new byte[9];
      Pack.longToLittleEndian(n, buf, 1);
      Assert.assertArrayEquals(expected, slice(buf, 1, 8));
      Assert.assertEquals(n, Pack.littleEndianToLong(buf, 1));
    }
  }

  @Test
  public void testOutOfBounds() {
    Assert.assertThrows(ArrayIndexOutOfBoundsException.class,
        () -> Pack.bigEndianToInt(new byte[4], 1));
    Assert.assertThrows(ArrayIndexOutOfBoundsException.class,
        () -> Pack.longToBigEndian(1L, new byte[8], 1));
  }

  private static byte[] slice(byte[] bytes, int off, int len) {
    byte[] r = new byte[len];
    System.arraycopy(bytes, off, r, 0, len);
    return r;
  }

}
