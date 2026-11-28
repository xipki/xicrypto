// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.crypto.jdk.internal.ec.math;

import org.junit.Assert;
import org.junit.Test;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * Compares the arithmetic of {@link VarTimeField} with that of {@link BigInteger}, for the
 * primes of the curves, with random values and the edge values 0, 1, 2, p-2, p-1 and those
 * with all limbs of all bits set below p.
 *
 * @author Lijun Liao (xipki)
 */
public class VarTimeFieldTest {

  private static final String[] CURVES = {"sm2p256v1", "secp256r1", "brainpoolP256r1",
      "secp384r1", "brainpoolP384r1", "brainpoolP512r1", "secp521r1"};

  @Test
  public void testArithmetic() {
    Random rnd = new Random(1);
    for (String name : CURVES) {
      BigInteger p = EcCurve.ofName(name).weierstrassCurve().field.p;
      VarTimeField f = new VarTimeField(p);
      List<BigInteger> values = new ArrayList<>();
      for (long v : new long[]{0, 1, 2}) {
        values.add(BigInteger.valueOf(v));
      }
      values.add(p.subtract(BigInteger.TWO));
      values.add(p.subtract(BigInteger.ONE));
      for (int bits = 64; bits < p.bitLength(); bits += 64) {
        values.add(BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE));
        values.add(BigInteger.ONE.shiftLeft(bits));
      }
      for (int i = 0; i < 200; i++) {
        values.add(new BigInteger(p.bitLength() + 8, rnd).mod(p));
      }

      for (BigInteger x : values) {
        long[] fx = f.fromBigInteger(x);
        Assert.assertEquals(x, f.toBigInteger(fx));
        Assert.assertEquals(x.multiply(x).mod(p), f.toBigInteger(f.sqr(fx)));
        Assert.assertEquals(x.negate().mod(p), f.toBigInteger(f.neg(fx)));
        Assert.assertEquals(x.signum() == 0, f.isZero(fx));
        BigInteger inv = (x.signum() == 0) ? BigInteger.ZERO : x.modInverse(p);
        Assert.assertEquals(inv, f.toBigInteger(f.inv(fx)));

        for (int j = 0; j < 20; j++) {
          BigInteger y = values.get(rnd.nextInt(values.size()));
          long[] fy = f.fromBigInteger(y);
          String msg = p.bitLength() + " bits: x=" + x.toString(16) + ", y=" + y.toString(16);
          Assert.assertEquals(msg, x.multiply(y).mod(p), f.toBigInteger(f.mul(fx, fy)));
          Assert.assertEquals(msg, x.add(y).mod(p), f.toBigInteger(f.add(fx, fy)));
          Assert.assertEquals(msg, x.subtract(y).mod(p), f.toBigInteger(f.sub(fx, fy)));
        }
      }
    }
  }

}
