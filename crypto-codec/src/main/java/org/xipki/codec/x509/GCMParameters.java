// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.codec.x509;

import org.xipki.codec.asn1.Asn1Encodable;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.util.Args;
import org.xipki.codec.exception.CodecException;

import java.math.BigInteger;

/**
 * <a href="https://tools.ietf.org/html/rfc5084">RFC 5084</a>: GCMParameters object.
 * <p>
 * <pre>
 GCMParameters ::= SEQUENCE {
   aes-nonce        OCTET STRING, -- recommended size is 12 octets
   aes-ICVlen       AES-GCM-ICVlen DEFAULT 12 }
 * </pre>
 *
 * @author Lijun Liao (xipki)
 */
public class GCMParameters extends Asn1Encodable {

  private final Asn1OctetString nonce;
  private final Asn1Integer icvLen;

  /** AES-GCM-ICVlen ::= INTEGER (12 | 13 | 14 | 15 | 16), see RFC 5084. */
  private static final int MIN_ICV_LEN = 12;

  private static final int MAX_ICV_LEN = 16;

  private static final int DEFAULT_ICV_LEN = 12;

  public static GCMParameters fromAsn1(Asn1Sequence seq) throws CodecException {
    int size = Args.sequenceSizeRange(seq, "seq", 1, 2);
    Asn1OctetString nonce = seq.getOctetStringAt(0);
    if (size == 1) {
      return new GCMParameters(nonce, new Asn1Integer(DEFAULT_ICV_LEN));
    }

    Asn1Integer icvLen = seq.getIntegerAt(1);
    BigInteger v = icvLen.getValue();
    if (v.compareTo(BigInteger.valueOf(MIN_ICV_LEN)) < 0
        || v.compareTo(BigInteger.valueOf(MAX_ICV_LEN)) > 0) {
      throw new CodecException("aes-ICVlen is not in [" + MIN_ICV_LEN + ", " + MAX_ICV_LEN
          + "]: " + v);
    }
    // DER (X.690 11.5): a value equal to its DEFAULT value shall not be encoded.
    if (icvLen.hasValue(DEFAULT_ICV_LEN)) {
      throw new CodecException("aes-ICVlen with the DEFAULT value " + DEFAULT_ICV_LEN
          + " must not be encoded");
    }
    return new GCMParameters(nonce, icvLen);
  }

  public GCMParameters(byte[] nonce, int icvLen) {
    this.nonce = new Asn1OctetString(Args.notNull(nonce, "nonce"));
    this.icvLen = new Asn1Integer(Args.range(icvLen, "icvLen", MIN_ICV_LEN, MAX_ICV_LEN));
  }

  public GCMParameters(Asn1OctetString nonce, Asn1Integer icvLen) {
    this.nonce = Args.notNull(nonce, "nonce");
    this.icvLen = Args.range(Args.notNull(icvLen, "icvLen"), "icvLen", MIN_ICV_LEN, MAX_ICV_LEN);
  }

  public Asn1OctetString getNonce() {
    return nonce;
  }

  public Asn1Integer getIcvLen() {
    return icvLen;
  }

  public byte[] nonce() {
    return nonce.getOctets();
  }

  public int icvLen() {
    return icvLen.intValueExact();
  }

  @Override
  public Asn1Primitive toAsn1Primitive() {
    return Asn1Sequence.buildIgnoreNull(nonce,
        icvLen == null || icvLen.hasValue(12) ? null : icvLen);
  }

  @Override
  public StringBuilder toString(StringBuilder buf, int indentLevel) {
    nonce.toStringWithLineSep(buf, indentLevel, "nonce", true);

    if (icvLen != null) {
      icvLen.toStringNoLineSep(buf, indentLevel, "icvLen", true);
    }

    return deleteLastNewLine(buf);
  }

}
