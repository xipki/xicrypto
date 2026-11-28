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

import java.util.Arrays;

/**
 * <a href="https://tools.ietf.org/html/rfc5084">RFC 5084</a>: CCMParameters object.
 * <p>
 * <pre>
 CCMParameters ::= SEQUENCE {
   aes-nonce        OCTET STRING, -- recommended size is 12 octets
   aes-ICVlen       AES-CCM-ICVlen DEFAULT 12 }
 * </pre>
 *
 * @author Lijun Liao (xipki)
 */
public class CCMParameters extends Asn1Encodable {

  private final Asn1OctetString nonce;
  private final Asn1Integer icvLen;

  /** AES-CCM-ICVlen ::= INTEGER (4 | 6 | 8 | 10 | 12 | 14 | 16), see RFC 5084. */
  private static final int[] ICV_LENS = {4, 6, 8, 10, 12, 14, 16};

  private static final int DEFAULT_ICV_LEN = 12;

  public static CCMParameters fromAsn1(Asn1Sequence seq) throws CodecException {
    int size = Args.sequenceSizeRange(seq, "seq", 1, 2);
    Asn1OctetString nonce = seq.getOctetStringAt(0);
    if (size == 1) {
      return new CCMParameters(nonce, new Asn1Integer(DEFAULT_ICV_LEN));
    }

    Asn1Integer icvLen = seq.getIntegerAt(1);
    if (!isValidIcvLen(icvLen)) {
      throw new CodecException("aes-ICVlen is not one of " + Arrays.toString(ICV_LENS)
          + ": " + icvLen.getValue());
    }
    // DER (X.690 11.5): a value equal to its DEFAULT value shall not be encoded.
    if (icvLen.hasValue(DEFAULT_ICV_LEN)) {
      throw new CodecException("aes-ICVlen with the DEFAULT value " + DEFAULT_ICV_LEN
          + " must not be encoded");
    }
    return new CCMParameters(nonce, icvLen);
  }

  private static boolean isValidIcvLen(Asn1Integer icvLen) {
    for (int len : ICV_LENS) {
      if (icvLen.hasValue(len)) {
        return true;
      }
    }
    return false;
  }

  public CCMParameters(Asn1OctetString nonce, Asn1Integer icvLen) {
    this.nonce = Args.notNull(nonce, "nonce");
    this.icvLen = Args.notNull(icvLen, "icvLen");
    if (!isValidIcvLen(icvLen)) {
      throw new IllegalArgumentException("icvLen is not one of " + Arrays.toString(ICV_LENS)
          + ": " + icvLen.getValue());
    }
  }

  public CCMParameters(byte[] nonce, int icvLen) {
    this(new Asn1OctetString(Args.notNull(nonce, "nonce")), new Asn1Integer(icvLen));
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
    return Asn1Sequence.buildIgnoreNull(nonce, icvLen.hasValue(12) ? null : icvLen);
  }

  @Override
  public StringBuilder toString(StringBuilder buf, int indentLevel) {
    nonce.toStringWithLineSep(buf, indentLevel, "nonce", true);
    icvLen.toStringNoLineSep(buf, indentLevel, "icvLen", true);

    return deleteLastNewLine(buf);
  }

}
