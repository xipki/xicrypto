// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.crypto.core.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.crypto.core.WeierstraussCurveEnum;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * WeierstraussCurveEnum test: the random scalar is uniformly distributed in [1, order - 1].
 *
 * @author Lijun Liao (xipki)
 */
public class WeierstraussCurveEnumTest {

  /** Returns first all 0xFF bytes, then all 0x00 bytes, then all 0x01 bytes. */
  private static class ScriptedRandom extends SecureRandom {

    private int call;

    @Override
    public void nextBytes(byte[] bytes) {
      byte b = (byte) ((call == 0) ? 0xFF : (call == 1) ? 0 : 1);
      call++;
      Arrays.fill(bytes, b);
    }

  }

  @Test
  public void testRandomScalarRejectsOutOfRange() {
    for (WeierstraussCurveEnum curve : WeierstraussCurveEnum.values()) {
      BigInteger order = curve.getOrder();
      int bitLength = order.bitLength();

      // 2^bitLength - 1 >= order and 0 are rejected; the value of the 0x01 bytes is taken.
      BigInteger k = curve.randomScalar(new ScriptedRandom());

      byte[] ones = new byte[(bitLength + 7) / 8];
      Arrays.fill(ones, (byte) 1);
      BigInteger expected = new BigInteger(1, ones).mod(BigInteger.ONE.shiftLeft(bitLength));
      Assert.assertEquals(curve.name(), expected, k);
    }
  }

  @Test
  public void testRandomScalarRange() {
    SecureRandom rnd = new SecureRandom();
    for (WeierstraussCurveEnum curve : WeierstraussCurveEnum.values()) {
      BigInteger order = curve.getOrder();
      for (int i = 0; i < 200; i++) {
        BigInteger k = curve.randomScalar(rnd);
        Assert.assertTrue(curve.name(), k.signum() > 0);
        Assert.assertTrue(curve.name(), k.compareTo(order) < 0);
      }

      // the generated key pair: the private key is in range, and its public key on the curve
      byte[][] kp = curve.generateKeyPair(rnd);
      BigInteger sk = new BigInteger(1, kp[0]);
      Assert.assertTrue(curve.name(), sk.signum() > 0 && sk.compareTo(order) < 0);
      Assert.assertArrayEquals(curve.name(), kp[1],
          curve.multiplyBase(sk).normalize().getEncoded(false));
    }
  }

}
