// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.crypto.jdk.internal.ec.math;

import java.math.BigInteger;

/**
 * Arithmetic in the prime field GF(p) for public values only (signature verification), in
 * Montgomery representation. It is not used with secrets: unlike {@link PrimeField}, it is not
 * required to be constant-time, e.g. {@link #inv(long[])} uses
 * {@link BigInteger#modInverse(BigInteger)}.
 * <p>
 * Elements are little-endian arrays of 64-bit limbs; the Montgomery radix is R = 2^(64n). The
 * products of the limbs are computed with {@link Math#unsignedMultiplyHigh(long, long)}; for the
 * fields of 256 bits, the multiplication is unrolled.
 *
 * @author Lijun Liao (xipki)
 */
final class VarTimeField {

  final BigInteger p;

  /** The number of 64-bit limbs. */
  private final int n;

  private final long[] pl;

  /** The limbs of p, for the unrolled multiplication of 4 limbs. */
  private final long p0;

  private final long p1;

  private final long p2;

  private final long p3;

  private final long n0inv;

  private final BigInteger r;

  private final BigInteger rInv;

  VarTimeField(BigInteger p) {
    if (p.signum() <= 0 || !p.testBit(0)) {
      throw new IllegalArgumentException("p is not an odd prime");
    }

    this.p = p;
    this.n = (p.bitLength() + 63) / 64;
    this.pl = toLimbs(p);
    this.p0 = pl[0];
    this.p1 = (n > 1) ? pl[1] : 0;
    this.p2 = (n > 2) ? pl[2] : 0;
    this.p3 = (n > 3) ? pl[3] : 0;

    // -p^{-1} mod 2^64 (Newton iteration, each step doubles the correct bits)
    long x = p0;
    for (int i = 0; i < 6; i++) {
      x *= 2 - p0 * x;
    }
    this.n0inv = -x;

    this.r = BigInteger.ONE.shiftLeft(64 * n).mod(p);
    this.rInv = r.modInverse(p);
  }

  long[] one() {
    return toLimbs(r);
  }

  /** Converts a value in [0, p) into Montgomery form. */
  long[] fromBigInteger(BigInteger v) {
    if (v.signum() < 0 || v.compareTo(p) >= 0) {
      throw new IllegalArgumentException("value out of range");
    }
    return toLimbs(v.multiply(r).mod(p));
  }

  BigInteger toBigInteger(long[] a) {
    return fromLimbs(a).multiply(rInv).mod(p);
  }

  /** Returns a^-1, or 0 for a = 0. */
  long[] inv(long[] a) {
    // a = x*R: the Montgomery form of x^-1 is x^-1 * R = (x*R)^-1 * R^2
    BigInteger v = fromLimbs(a);
    return (v.signum() == 0) ? new long[n]
        : toLimbs(v.modInverse(p).multiply(r).multiply(r).mod(p));
  }

  boolean isZero(long[] a) {
    long acc = 0;
    for (int i = 0; i < n; i++) {
      acc |= a[i];
    }
    return acc == 0;
  }

  /** The carry of s = x + y + c, c in {0, 1}. */
  private static long carry(long x, long y, long s) {
    return ((x & y) | ((x | y) & ~s)) >>> 63;
  }

  /**
   * The carry of s = x + y (without carry-in): an unsigned comparison, faster than
   * {@link #carry(long, long, long)}.
   */
  private static long carry2(long x, long s) {
    return Long.compareUnsigned(s, x) < 0 ? 1 : 0;
  }

  /** The borrow of d = x - y - b, b in {0, 1}. */
  private static long borrow(long x, long y, long d) {
    return ((~x & y) | (~(x ^ y) & d)) >>> 63;
  }

  long[] add(long[] a, long[] b) {
    if (n == 4) {
      return add4(a, b);
    }

    long[] s = new long[n];
    long c = 0;
    for (int i = 0; i < n; i++) {
      long ai = a[i];
      long bi = b[i];
      long t = ai + bi + c;
      c = carry(ai, bi, t);
      s[i] = t;
    }
    return reduceOnce(s, c);
  }

  long[] sub(long[] a, long[] b) {
    if (n == 4) {
      return sub4(a, b);
    }

    long[] d = new long[n];
    long bw = 0;
    for (int i = 0; i < n; i++) {
      long ai = a[i];
      long bi = b[i];
      long t = ai - bi - bw;
      bw = borrow(ai, bi, t);
      d[i] = t;
    }

    if (bw != 0) {
      // add p
      long c = 0;
      for (int i = 0; i < n; i++) {
        long di = d[i];
        long pi = pl[i];
        long t = di + pi + c;
        c = carry(di, pi, t);
        d[i] = t;
      }
    }
    return d;
  }

  /**
   * Addition of 4 limbs, unrolled and without branches: the branches of a loop with a
   * comparison depend on the data and are often mispredicted.
   */
  private long[] add4(long[] a, long[] b) {
    final long a0 = a[0];
    final long a1 = a[1];
    final long a2 = a[2];
    final long a3 = a[3];
    final long b0 = b[0];
    final long b1 = b[1];
    final long b2 = b[2];
    final long b3 = b[3];
    long s0 = a0 + b0;
    long c = carry(a0, b0, s0);
    long s1 = a1 + b1 + c;
    c = carry(a1, b1, s1);
    long s2 = a2 + b2 + c;
    c = carry(a2, b2, s2);
    long s3 = a3 + b3 + c;
    c = carry(a3, b3, s3);

    // subtract p if the sum (c s3 s2 s1 s0) is not below p
    long d0 = s0 - p0;
    long bw = borrow(s0, p0, d0);
    long d1 = s1 - p1 - bw;
    bw = borrow(s1, p1, d1);
    long d2 = s2 - p2 - bw;
    bw = borrow(s2, p2, d2);
    long d3 = s3 - p3 - bw;
    bw = borrow(s3, p3, d3);
    long mask = -(c | (bw ^ 1));
    return new long[]{(d0 & mask) | (s0 & ~mask), (d1 & mask) | (s1 & ~mask),
        (d2 & mask) | (s2 & ~mask), (d3 & mask) | (s3 & ~mask)};
  }

  /** Subtraction of 4 limbs, unrolled and without branches, see {@link #add4}. */
  private long[] sub4(long[] a, long[] b) {
    final long a0 = a[0];
    final long a1 = a[1];
    final long a2 = a[2];
    final long a3 = a[3];
    final long b0 = b[0];
    final long b1 = b[1];
    final long b2 = b[2];
    final long b3 = b[3];
    long d0 = a0 - b0;
    long bw = borrow(a0, b0, d0);
    long d1 = a1 - b1 - bw;
    bw = borrow(a1, b1, d1);
    long d2 = a2 - b2 - bw;
    bw = borrow(a2, b2, d2);
    long d3 = a3 - b3 - bw;
    bw = borrow(a3, b3, d3);

    // add p if the difference is negative
    long mask = -bw;
    long q0 = p0 & mask;
    long q1 = p1 & mask;
    long q2 = p2 & mask;
    long q3 = p3 & mask;
    long s0 = d0 + q0;
    long c = carry(d0, q0, s0);
    long s1 = d1 + q1 + c;
    c = carry(d1, q1, s1);
    long s2 = d2 + q2 + c;
    c = carry(d2, q2, s2);
    long s3 = d3 + q3 + c;
    return new long[]{s0, s1, s2, s3};
  }

  long[] neg(long[] a) {
    return sub(new long[n], a);
  }

  /** Montgomery multiplication: returns a * b * R^{-1} mod p. */
  long[] mul(long[] a, long[] b) {
    return (n == 4) ? mul4(a, b) : mulN(a, b);
  }

  long[] sqr(long[] a) {
    return (n == 4) ? sqr4(a) : mulN(a, a);
  }

  /** Montgomery multiplication (CIOS) of n limbs. */
  private long[] mulN(long[] a, long[] b) {
    long[] t = new long[n + 2];
    for (int i = 0; i < n; i++) {
      long ai = a[i];
      long c = 0;
      for (int j = 0; j < n; j++) {
        long bj = b[j];
        long tj = t[j];
        long lo = ai * bj;
        long hi = Math.unsignedMultiplyHigh(ai, bj);
        long s = tj + lo;
        hi += carry2(tj, s);
        long u = s + c;
        hi += carry2(s, u);
        t[j] = u;
        c = hi;
      }
      long s = t[n] + c;
      t[n + 1] = carry2(t[n], s);
      t[n] = s;

      long m = t[0] * n0inv;
      long lo = m * pl[0];
      long hi = Math.unsignedMultiplyHigh(m, pl[0]);
      long s0 = t[0] + lo;
      c = hi + carry2(t[0], s0);
      for (int j = 1; j < n; j++) {
        long pj = pl[j];
        long tj = t[j];
        lo = m * pj;
        hi = Math.unsignedMultiplyHigh(m, pj);
        long u = tj + lo;
        hi += carry2(tj, u);
        long v = u + c;
        hi += carry2(u, v);
        t[j - 1] = v;
        c = hi;
      }
      s = t[n] + c;
      t[n - 1] = s;
      t[n] = t[n + 1] + carry2(t[n], s);
    }

    long[] res = new long[n];
    System.arraycopy(t, 0, res, 0, n);
    return reduceOnce(res, t[n]);
  }

  /**
   * Montgomery squaring of 4 limbs, unrolled: the full square with 10 products (the 6 cross
   * products are computed once and doubled), then the Montgomery reduction.
   */
  private long[] sqr4(long[] a) {
    final long a0 = a[0];
    final long a1 = a[1];
    final long a2 = a[2];
    final long a3 = a[3];
    long lo;
    long hi;
    long s;
    long u;
    long c;

    // the cross products a_i * a_j (i < j), at the limbs r1..r6
    long r1 = a0 * a1;
    c = Math.unsignedMultiplyHigh(a0, a1);
    lo = a0 * a2;
    hi = Math.unsignedMultiplyHigh(a0, a2);
    long r2 = lo + c;
    c = hi + carry2(lo, r2);
    lo = a0 * a3;
    hi = Math.unsignedMultiplyHigh(a0, a3);
    long r3 = lo + c;
    long r4 = hi + carry2(lo, r3);

    lo = a1 * a2;
    hi = Math.unsignedMultiplyHigh(a1, a2);
    s = r3 + lo;
    c = hi + carry2(r3, s);
    r3 = s;
    lo = a1 * a3;
    hi = Math.unsignedMultiplyHigh(a1, a3);
    s = r4 + lo;
    hi += carry2(r4, s);
    u = s + c;
    hi += carry2(s, u);
    r4 = u;
    long r5 = hi;

    lo = a2 * a3;
    hi = Math.unsignedMultiplyHigh(a2, a3);
    s = r5 + lo;
    long r6 = hi + carry2(r5, s);
    r5 = s;

    // doubled
    long r7 = r6 >>> 63;
    r6 = (r6 << 1) | (r5 >>> 63);
    r5 = (r5 << 1) | (r4 >>> 63);
    r4 = (r4 << 1) | (r3 >>> 63);
    r3 = (r3 << 1) | (r2 >>> 63);
    r2 = (r2 << 1) | (r1 >>> 63);
    r1 = r1 << 1;

    // + the squares a_i^2 at the limbs 2i, 2i+1
    long r0 = a0 * a0;
    hi = Math.unsignedMultiplyHigh(a0, a0);
    s = r1 + hi;
    c = carry2(r1, s);
    r1 = s;
    lo = a1 * a1;
    hi = Math.unsignedMultiplyHigh(a1, a1);
    s = r2 + lo + c;
    c = carry(r2, lo, s);
    r2 = s;
    s = r3 + hi + c;
    c = carry(r3, hi, s);
    r3 = s;
    lo = a2 * a2;
    hi = Math.unsignedMultiplyHigh(a2, a2);
    s = r4 + lo + c;
    c = carry(r4, lo, s);
    r4 = s;
    s = r5 + hi + c;
    c = carry(r5, hi, s);
    r5 = s;
    lo = a3 * a3;
    hi = Math.unsignedMultiplyHigh(a3, a3);
    s = r6 + lo + c;
    c = carry(r6, lo, s);
    r6 = s;
    s = r7 + hi + c;
    c = carry(r7, hi, s);
    r7 = s;

    // Montgomery reduction of (r7 .. r0): 4 times, add m * p with m = r_i * n0inv, so that the
    // limb r_i becomes zero. pending is the carry into the limb i + 5.
    long m;
    long pending = 0;

    m = r0 * n0inv;
    lo = m * p0;
    hi = Math.unsignedMultiplyHigh(m, p0);
    s = r0 + lo;
    c = hi + carry2(r0, s);
    lo = m * p1;
    hi = Math.unsignedMultiplyHigh(m, p1);
    s = r1 + lo;
    hi += carry2(r1, s);
    u = s + c;
    hi += carry2(s, u);
    r1 = u;
    c = hi;
    lo = m * p2;
    hi = Math.unsignedMultiplyHigh(m, p2);
    s = r2 + lo;
    hi += carry2(r2, s);
    u = s + c;
    hi += carry2(s, u);
    r2 = u;
    c = hi;
    lo = m * p3;
    hi = Math.unsignedMultiplyHigh(m, p3);
    s = r3 + lo;
    hi += carry2(r3, s);
    u = s + c;
    hi += carry2(s, u);
    r3 = u;
    c = hi;
    s = r4 + c;
    hi = carry2(r4, s);
    u = s + pending;
    pending = hi + carry2(s, u);
    r4 = u;

    m = r1 * n0inv;
    lo = m * p0;
    hi = Math.unsignedMultiplyHigh(m, p0);
    s = r1 + lo;
    c = hi + carry2(r1, s);
    lo = m * p1;
    hi = Math.unsignedMultiplyHigh(m, p1);
    s = r2 + lo;
    hi += carry2(r2, s);
    u = s + c;
    hi += carry2(s, u);
    r2 = u;
    c = hi;
    lo = m * p2;
    hi = Math.unsignedMultiplyHigh(m, p2);
    s = r3 + lo;
    hi += carry2(r3, s);
    u = s + c;
    hi += carry2(s, u);
    r3 = u;
    c = hi;
    lo = m * p3;
    hi = Math.unsignedMultiplyHigh(m, p3);
    s = r4 + lo;
    hi += carry2(r4, s);
    u = s + c;
    hi += carry2(s, u);
    r4 = u;
    c = hi;
    s = r5 + c;
    hi = carry2(r5, s);
    u = s + pending;
    pending = hi + carry2(s, u);
    r5 = u;

    m = r2 * n0inv;
    lo = m * p0;
    hi = Math.unsignedMultiplyHigh(m, p0);
    s = r2 + lo;
    c = hi + carry2(r2, s);
    lo = m * p1;
    hi = Math.unsignedMultiplyHigh(m, p1);
    s = r3 + lo;
    hi += carry2(r3, s);
    u = s + c;
    hi += carry2(s, u);
    r3 = u;
    c = hi;
    lo = m * p2;
    hi = Math.unsignedMultiplyHigh(m, p2);
    s = r4 + lo;
    hi += carry2(r4, s);
    u = s + c;
    hi += carry2(s, u);
    r4 = u;
    c = hi;
    lo = m * p3;
    hi = Math.unsignedMultiplyHigh(m, p3);
    s = r5 + lo;
    hi += carry2(r5, s);
    u = s + c;
    hi += carry2(s, u);
    r5 = u;
    c = hi;
    s = r6 + c;
    hi = carry2(r6, s);
    u = s + pending;
    pending = hi + carry2(s, u);
    r6 = u;

    m = r3 * n0inv;
    lo = m * p0;
    hi = Math.unsignedMultiplyHigh(m, p0);
    s = r3 + lo;
    c = hi + carry2(r3, s);
    lo = m * p1;
    hi = Math.unsignedMultiplyHigh(m, p1);
    s = r4 + lo;
    hi += carry2(r4, s);
    u = s + c;
    hi += carry2(s, u);
    r4 = u;
    c = hi;
    lo = m * p2;
    hi = Math.unsignedMultiplyHigh(m, p2);
    s = r5 + lo;
    hi += carry2(r5, s);
    u = s + c;
    hi += carry2(s, u);
    r5 = u;
    c = hi;
    lo = m * p3;
    hi = Math.unsignedMultiplyHigh(m, p3);
    s = r6 + lo;
    hi += carry2(r6, s);
    u = s + c;
    hi += carry2(s, u);
    r6 = u;
    c = hi;
    s = r7 + c;
    hi = carry2(r7, s);
    u = s + pending;
    pending = hi + carry2(s, u);
    r7 = u;

    // the result (pending r7 r6 r5 r4) is below 2p: subtract p if it is not below p
    long d0 = r4 - p0;
    long bw = borrow(r4, p0, d0);
    long d1 = r5 - p1 - bw;
    bw = borrow(r5, p1, d1);
    long d2 = r6 - p2 - bw;
    bw = borrow(r6, p2, d2);
    long d3 = r7 - p3 - bw;
    bw = borrow(r7, p3, d3);
    long mask = -(pending | (bw ^ 1));
    return new long[]{(d0 & mask) | (r4 & ~mask), (d1 & mask) | (r5 & ~mask),
        (d2 & mask) | (r6 & ~mask), (d3 & mask) | (r7 & ~mask)};
  }


  /** Montgomery multiplication (CIOS) of 4 limbs, unrolled. */
  private long[] mul4(long[] a, long[] b) {
    final long b0 = b[0];
    final long b1 = b[1];
    final long b2 = b[2];
    final long b3 = b[3];
    long t0 = 0;
    long t1 = 0;
    long t2 = 0;
    long t3 = 0;
    long t4 = 0;
    long t5;
    long ai;
    long c;
    long lo;
    long hi;
    long s;
    long u;
    long m;

    // a[0] * b
    ai = a[0];
    c = 0;
    lo = ai * b0;
    hi = Math.unsignedMultiplyHigh(ai, b0);
    s = t0 + lo;
    hi += carry2(t0, s);
    u = s + c;
    hi += carry2(s, u);
    t0 = u;
    c = hi;
    lo = ai * b1;
    hi = Math.unsignedMultiplyHigh(ai, b1);
    s = t1 + lo;
    hi += carry2(t1, s);
    u = s + c;
    hi += carry2(s, u);
    t1 = u;
    c = hi;
    lo = ai * b2;
    hi = Math.unsignedMultiplyHigh(ai, b2);
    s = t2 + lo;
    hi += carry2(t2, s);
    u = s + c;
    hi += carry2(s, u);
    t2 = u;
    c = hi;
    lo = ai * b3;
    hi = Math.unsignedMultiplyHigh(ai, b3);
    s = t3 + lo;
    hi += carry2(t3, s);
    u = s + c;
    hi += carry2(s, u);
    t3 = u;
    c = hi;
    s = t4 + c;
    t5 = carry2(t4, s);
    t4 = s;
    // + m * p, shifted by one limb
    m = t0 * n0inv;
    lo = m * p0;
    hi = Math.unsignedMultiplyHigh(m, p0);
    s = t0 + lo;
    c = hi + carry2(t0, s);
    lo = m * p1;
    hi = Math.unsignedMultiplyHigh(m, p1);
    s = t1 + lo;
    hi += carry2(t1, s);
    u = s + c;
    hi += carry2(s, u);
    t0 = u;
    c = hi;
    lo = m * p2;
    hi = Math.unsignedMultiplyHigh(m, p2);
    s = t2 + lo;
    hi += carry2(t2, s);
    u = s + c;
    hi += carry2(s, u);
    t1 = u;
    c = hi;
    lo = m * p3;
    hi = Math.unsignedMultiplyHigh(m, p3);
    s = t3 + lo;
    hi += carry2(t3, s);
    u = s + c;
    hi += carry2(s, u);
    t2 = u;
    c = hi;
    s = t4 + c;
    t3 = s;
    t4 = t5 + carry2(t4, s);

    // a[1] * b
    ai = a[1];
    c = 0;
    lo = ai * b0;
    hi = Math.unsignedMultiplyHigh(ai, b0);
    s = t0 + lo;
    hi += carry2(t0, s);
    u = s + c;
    hi += carry2(s, u);
    t0 = u;
    c = hi;
    lo = ai * b1;
    hi = Math.unsignedMultiplyHigh(ai, b1);
    s = t1 + lo;
    hi += carry2(t1, s);
    u = s + c;
    hi += carry2(s, u);
    t1 = u;
    c = hi;
    lo = ai * b2;
    hi = Math.unsignedMultiplyHigh(ai, b2);
    s = t2 + lo;
    hi += carry2(t2, s);
    u = s + c;
    hi += carry2(s, u);
    t2 = u;
    c = hi;
    lo = ai * b3;
    hi = Math.unsignedMultiplyHigh(ai, b3);
    s = t3 + lo;
    hi += carry2(t3, s);
    u = s + c;
    hi += carry2(s, u);
    t3 = u;
    c = hi;
    s = t4 + c;
    t5 = carry2(t4, s);
    t4 = s;
    // + m * p, shifted by one limb
    m = t0 * n0inv;
    lo = m * p0;
    hi = Math.unsignedMultiplyHigh(m, p0);
    s = t0 + lo;
    c = hi + carry2(t0, s);
    lo = m * p1;
    hi = Math.unsignedMultiplyHigh(m, p1);
    s = t1 + lo;
    hi += carry2(t1, s);
    u = s + c;
    hi += carry2(s, u);
    t0 = u;
    c = hi;
    lo = m * p2;
    hi = Math.unsignedMultiplyHigh(m, p2);
    s = t2 + lo;
    hi += carry2(t2, s);
    u = s + c;
    hi += carry2(s, u);
    t1 = u;
    c = hi;
    lo = m * p3;
    hi = Math.unsignedMultiplyHigh(m, p3);
    s = t3 + lo;
    hi += carry2(t3, s);
    u = s + c;
    hi += carry2(s, u);
    t2 = u;
    c = hi;
    s = t4 + c;
    t3 = s;
    t4 = t5 + carry2(t4, s);

    // a[2] * b
    ai = a[2];
    c = 0;
    lo = ai * b0;
    hi = Math.unsignedMultiplyHigh(ai, b0);
    s = t0 + lo;
    hi += carry2(t0, s);
    u = s + c;
    hi += carry2(s, u);
    t0 = u;
    c = hi;
    lo = ai * b1;
    hi = Math.unsignedMultiplyHigh(ai, b1);
    s = t1 + lo;
    hi += carry2(t1, s);
    u = s + c;
    hi += carry2(s, u);
    t1 = u;
    c = hi;
    lo = ai * b2;
    hi = Math.unsignedMultiplyHigh(ai, b2);
    s = t2 + lo;
    hi += carry2(t2, s);
    u = s + c;
    hi += carry2(s, u);
    t2 = u;
    c = hi;
    lo = ai * b3;
    hi = Math.unsignedMultiplyHigh(ai, b3);
    s = t3 + lo;
    hi += carry2(t3, s);
    u = s + c;
    hi += carry2(s, u);
    t3 = u;
    c = hi;
    s = t4 + c;
    t5 = carry2(t4, s);
    t4 = s;
    // + m * p, shifted by one limb
    m = t0 * n0inv;
    lo = m * p0;
    hi = Math.unsignedMultiplyHigh(m, p0);
    s = t0 + lo;
    c = hi + carry2(t0, s);
    lo = m * p1;
    hi = Math.unsignedMultiplyHigh(m, p1);
    s = t1 + lo;
    hi += carry2(t1, s);
    u = s + c;
    hi += carry2(s, u);
    t0 = u;
    c = hi;
    lo = m * p2;
    hi = Math.unsignedMultiplyHigh(m, p2);
    s = t2 + lo;
    hi += carry2(t2, s);
    u = s + c;
    hi += carry2(s, u);
    t1 = u;
    c = hi;
    lo = m * p3;
    hi = Math.unsignedMultiplyHigh(m, p3);
    s = t3 + lo;
    hi += carry2(t3, s);
    u = s + c;
    hi += carry2(s, u);
    t2 = u;
    c = hi;
    s = t4 + c;
    t3 = s;
    t4 = t5 + carry2(t4, s);

    // a[3] * b
    ai = a[3];
    c = 0;
    lo = ai * b0;
    hi = Math.unsignedMultiplyHigh(ai, b0);
    s = t0 + lo;
    hi += carry2(t0, s);
    u = s + c;
    hi += carry2(s, u);
    t0 = u;
    c = hi;
    lo = ai * b1;
    hi = Math.unsignedMultiplyHigh(ai, b1);
    s = t1 + lo;
    hi += carry2(t1, s);
    u = s + c;
    hi += carry2(s, u);
    t1 = u;
    c = hi;
    lo = ai * b2;
    hi = Math.unsignedMultiplyHigh(ai, b2);
    s = t2 + lo;
    hi += carry2(t2, s);
    u = s + c;
    hi += carry2(s, u);
    t2 = u;
    c = hi;
    lo = ai * b3;
    hi = Math.unsignedMultiplyHigh(ai, b3);
    s = t3 + lo;
    hi += carry2(t3, s);
    u = s + c;
    hi += carry2(s, u);
    t3 = u;
    c = hi;
    s = t4 + c;
    t5 = carry2(t4, s);
    t4 = s;
    // + m * p, shifted by one limb
    m = t0 * n0inv;
    lo = m * p0;
    hi = Math.unsignedMultiplyHigh(m, p0);
    s = t0 + lo;
    c = hi + carry2(t0, s);
    lo = m * p1;
    hi = Math.unsignedMultiplyHigh(m, p1);
    s = t1 + lo;
    hi += carry2(t1, s);
    u = s + c;
    hi += carry2(s, u);
    t0 = u;
    c = hi;
    lo = m * p2;
    hi = Math.unsignedMultiplyHigh(m, p2);
    s = t2 + lo;
    hi += carry2(t2, s);
    u = s + c;
    hi += carry2(s, u);
    t1 = u;
    c = hi;
    lo = m * p3;
    hi = Math.unsignedMultiplyHigh(m, p3);
    s = t3 + lo;
    hi += carry2(t3, s);
    u = s + c;
    hi += carry2(s, u);
    t2 = u;
    c = hi;
    s = t4 + c;
    t3 = s;
    t4 = t5 + carry2(t4, s);

    // the result (t4 t3 t2 t1 t0) is below 2p: subtract p if it is not below p
    long d0 = t0 - p0;
    long bw = borrow(t0, p0, d0);
    long d1 = t1 - p1 - bw;
    bw = borrow(t1, p1, d1);
    long d2 = t2 - p2 - bw;
    bw = borrow(t2, p2, d2);
    long d3 = t3 - p3 - bw;
    bw = borrow(t3, p3, d3);
    long mask = -(t4 | (bw ^ 1));
    return new long[]{(d0 & mask) | (t0 & ~mask), (d1 & mask) | (t1 & ~mask),
        (d2 & mask) | (t2 & ~mask), (d3 & mask) | (t3 & ~mask)};
  }

  /** Given v < 2p, represented by the limbs and a carry, returns v mod p, in place. */
  private long[] reduceOnce(long[] v, long carry) {
    if (carry == 0) {
      // compare v with p, from the most significant limb
      for (int i = n - 1; i >= 0; i--) {
        if (v[i] != pl[i]) {
          if (Long.compareUnsigned(v[i], pl[i]) < 0) {
            return v;
          }
          break;
        }
      }
    }

    long bw = 0;
    for (int i = 0; i < n; i++) {
      long vi = v[i];
      long pi = pl[i];
      long d = vi - pi - bw;
      bw = borrow(vi, pi, d);
      v[i] = d;
    }
    return v;
  }

  private long[] toLimbs(BigInteger v) {
    long[] limbs = new long[n];
    for (int i = 0; i < n; i++) {
      limbs[i] = v.shiftRight(64 * i).longValue();
    }
    return limbs;
  }

  private static BigInteger fromLimbs(long[] a) {
    byte[] be = new byte[8 * a.length];
    for (int i = 0; i < a.length; i++) {
      long v = a[i];
      for (int j = 0; j < 8; j++) {
        be[be.length - 1 - 8 * i - j] = (byte) (v >>> (8 * j));
      }
    }
    return new BigInteger(1, be);
  }

}
