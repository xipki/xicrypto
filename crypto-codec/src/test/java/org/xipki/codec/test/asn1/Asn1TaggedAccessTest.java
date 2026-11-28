// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.codec.test.asn1;

import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1RelativeOID;
import org.bouncycastle.asn1.BEROctetString;
import org.bouncycastle.asn1.BERSequence;
import org.bouncycastle.asn1.BERTaggedObject;
import org.bouncycastle.asn1.DERBMPString;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERGeneralizedTime;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERPrintableString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTCTime;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.DERVisibleString;
import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.asn1.AbstractAsn1Collection;
import org.xipki.codec.asn1.Asn1BitString;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1Null;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1TaggedObject;
import org.xipki.codec.asn1.Asn1Utf8String;
import org.xipki.codec.asn1.Asn1Util;
import org.xipki.codec.asn1.PrimitiveType;
import org.xipki.codec.exception.CodecException;

import java.math.BigInteger;
import java.time.Instant;
import java.util.List;

/**
 * Tests the typed accessors of {@link AbstractAsn1Collection} and {@link Asn1TaggedObject}
 * for every universal type, untagged, EXPLICIT and IMPLICIT tagged, with DER and BER
 * (indefinite-length) encoded input from BouncyCastle.
 *
 * @author Lijun Liao (xipki)
 */
public class Asn1TaggedAccessTest {

  private static final Instant TIME = Instant.parse("2026-01-02T03:04:05Z");

  // index in the sequence == tag number of the tagged element.
  private static final int BOOLEAN = 0;
  private static final int INTEGER = 1;
  private static final int ENUMERATED = 2;
  private static final int OCTET_STRING = 3;
  private static final int BIT_STRING = 4;
  private static final int OID = 5;
  private static final int RELATIVE_OID = 6;
  private static final int UTF8 = 7;
  private static final int PRINTABLE = 8;
  private static final int IA5 = 9;
  private static final int BMP = 10;
  private static final int VISIBLE = 11;
  private static final int UTC_TIME = 12;
  private static final int GENERALIZED_TIME = 13;
  private static final int SEQUENCE = 14;
  private static final int SET = 15;
  private static final int NULL = 16;

  private static ASN1Encodable[] bcValues() {
    return new ASN1Encodable[] {
        ASN1Boolean.TRUE,
        new ASN1Integer(-5),
        new ASN1Enumerated(3),
        new DEROctetString(new byte[] {1, 2}),
        new DERBitString(new byte[] {(byte) 0x80}, 7),
        new ASN1ObjectIdentifier("1.2.840.113549"),
        new ASN1RelativeOID("8.571"),
        new DERUTF8String("ü水"),
        new DERPrintableString("Ab 1"),
        new DERIA5String("a@b.c"),
        new DERBMPString("水"),
        new DERVisibleString("vis"),
        new DERUTCTime("260102030405Z"),
        new DERGeneralizedTime("20260102030405Z"),
        new DERSequence(new ASN1Integer(1)),
        new DERSet(new ASN1Integer(2)),
        DERNull.INSTANCE};
  }

  @Test
  public void testUntagged() throws Exception {
    byte[] encoded = new DERSequence(bcValues()).getEncoded();
    Asn1Sequence seq = Asn1Sequence.fromEncoded(encoded);
    Assert.assertArrayEquals(encoded, seq.getEncoded());
    Assert.assertEquals(17, seq.size());
    Assert.assertFalse(seq.isEmpty());
    Assert.assertEquals(17, seq.getValues().size());

    Assert.assertTrue(seq.getBooleanAt(BOOLEAN).isTrue());
    Assert.assertEquals(BigInteger.valueOf(-5), seq.getIntegerAt(INTEGER).getValue());
    Assert.assertThrows(CodecException.class, () -> seq.getNonNegativeIntegerAt(INTEGER));
    Assert.assertEquals(3, seq.getEnumeratedAt(ENUMERATED).getValue());
    Assert.assertArrayEquals(new byte[] {1, 2}, seq.getOctetStringAt(OCTET_STRING).getOctets());
    Assert.assertEquals(7, seq.getBitStringAt(BIT_STRING).getUnusedBits());
    Assert.assertEquals("1.2.840.113549", seq.getOidAt(OID).getId());
    Assert.assertEquals("8.571", seq.getRelativeOidAt(RELATIVE_OID).getId());
    Assert.assertEquals("ü水", seq.getUtf8StringAt(UTF8).getString());
    Assert.assertEquals("Ab 1", seq.getPrintableStringAt(PRINTABLE).getString());
    Assert.assertEquals("a@b.c", seq.getIA5StringAt(IA5).getString());
    Assert.assertEquals("水", seq.getBmpString(BMP).getString());
    Assert.assertEquals("vis", seq.getVisibleStringAt(VISIBLE).getString());
    Assert.assertEquals(TIME, seq.getUtcTimeAt(UTC_TIME).getTime());
    Assert.assertEquals(TIME, seq.getGeneralizedTimeAt(GENERALIZED_TIME).getTime());
    Assert.assertEquals(TIME, seq.getTimeAt(UTC_TIME).getTime());
    Assert.assertEquals(TIME, seq.getTimeAt(GENERALIZED_TIME).getTime());
    Assert.assertEquals(1, seq.getSequenceAt(SEQUENCE).size());
    Assert.assertEquals(1, seq.getSetAt(SET).size());
    Assert.assertSame(Asn1Null.INSTANCE, seq.getObjectAt(NULL).asNull());

    // getString() accepts every string type
    for (int i : new int[] {UTF8, PRINTABLE, IA5, BMP, VISIBLE}) {
      Assert.assertNotNull(seq.getString(i).getString());
    }
    Assert.assertThrows(CodecException.class, () -> seq.getString(INTEGER));
    Assert.assertThrows(CodecException.class, () -> seq.getTimeAt(INTEGER));

    // wrong types
    Assert.assertThrows(CodecException.class, () -> seq.getBooleanAt(INTEGER));
    Assert.assertThrows(CodecException.class, () -> seq.getEnumeratedAt(INTEGER));
    Assert.assertThrows(CodecException.class, () -> seq.getUtcTimeAt(GENERALIZED_TIME));
    Assert.assertThrows(CodecException.class, () -> seq.getGeneralizedTimeAt(UTC_TIME));
    Assert.assertThrows(CodecException.class, () -> seq.getRelativeOidAt(OID));
    Assert.assertThrows(CodecException.class, () -> seq.getPrintableStringAt(IA5));
    Assert.assertThrows(CodecException.class, () -> seq.getUtf8StringAt(IA5));
    Assert.assertThrows(CodecException.class, () -> seq.getBmpString(UTF8));
    Assert.assertThrows(CodecException.class, () -> seq.getVisibleStringAt(UTF8));
    Assert.assertThrows(CodecException.class, () -> seq.getTaggedAt(INTEGER));

    // the type predicates
    Assert.assertTrue(seq.hasBoolean(BOOLEAN));
    Assert.assertTrue(seq.hasInteger(INTEGER));
    Assert.assertTrue(seq.hasOctetString(OCTET_STRING));
    Assert.assertTrue(seq.hasBitString(BIT_STRING));
    Assert.assertTrue(seq.hasOid(OID));
    Assert.assertTrue(seq.hasUtf8String(UTF8));
    Assert.assertTrue(seq.hasIA5String(IA5));
    Assert.assertTrue(seq.hasGeneralizedTime(GENERALIZED_TIME));
    Assert.assertTrue(seq.hasSequence(SEQUENCE));
    Assert.assertTrue(seq.hasSet(SET));
    Assert.assertTrue(seq.notHasBoolean(INTEGER));
    Assert.assertTrue(seq.notHasInteger(BOOLEAN));
    Assert.assertTrue(seq.notHasOctetString(BOOLEAN));
    Assert.assertTrue(seq.notHasBitString(BOOLEAN));
    Assert.assertTrue(seq.notHasOid(BOOLEAN));
    Assert.assertTrue(seq.notHasUtf8String(BOOLEAN));
    Assert.assertTrue(seq.notHasIA5String(BOOLEAN));
    Assert.assertTrue(seq.notHasGeneralizedTime(BOOLEAN));
    Assert.assertTrue(seq.notHasSequence(BOOLEAN));
    Assert.assertTrue(seq.notHasSet(BOOLEAN));
    // index beyond the end
    Assert.assertFalse(seq.hasBoolean(100));
    Assert.assertTrue(seq.hasAnyType(UTC_TIME, PrimitiveType.GENERALIZED_TIME,
        PrimitiveType.UTC_TIME));
    Assert.assertFalse(seq.hasAnyType(UTC_TIME, PrimitiveType.INTEGER));
    Assert.assertFalse(seq.hasAnyType(UTC_TIME));
    Assert.assertFalse(seq.hasAnyType(100, PrimitiveType.UTC_TIME));
    Assert.assertFalse(seq.isTaggedAt(BOOLEAN));
    Assert.assertTrue(seq.isNotTaggedAt(BOOLEAN));
    Assert.assertTrue(seq.isNotTaggedAt(BOOLEAN, 0));
    Assert.assertFalse(seq.isTaggedAt(100));
    Assert.assertFalse(seq.isTaggedAt(100, 0));

    Assert.assertFalse(seq.toString().isEmpty());

    // the type casts of Asn1Primitive
    Assert.assertTrue(seq.getObjectAt(BOOLEAN).asBoolean().isTrue());
    Assert.assertEquals(BigInteger.valueOf(-5), seq.getObjectAt(INTEGER).asInteger().getValue());
    Assert.assertEquals(3, seq.getObjectAt(ENUMERATED).asEnumerated().getValue());
    Assert.assertEquals(2, seq.getObjectAt(OCTET_STRING).asOctetString().getOctets().length);
    Assert.assertEquals(7, seq.getObjectAt(BIT_STRING).asBitString().getUnusedBits());
    Assert.assertEquals("1.2.840.113549", seq.getObjectAt(OID).asOid().getId());
    Assert.assertEquals("8.571", seq.getObjectAt(RELATIVE_OID).asRelativeOid().getId());
    Assert.assertEquals("Ab 1", seq.getObjectAt(PRINTABLE).asPrintableString().getString());
    Assert.assertEquals("\u00fc\u6c34", seq.getObjectAt(UTF8).asUtf8String().getString());
    Assert.assertEquals("a@b.c", seq.getObjectAt(IA5).asIA5String().getString());
    Assert.assertEquals("\u6c34", seq.getObjectAt(BMP).asBmpString().getString());
    Assert.assertEquals("vis", seq.getObjectAt(VISIBLE).asVisibleString().getString());
    Assert.assertEquals(TIME, seq.getObjectAt(UTC_TIME).asUtcTime().getTime());
    Assert.assertEquals(TIME, seq.getObjectAt(GENERALIZED_TIME).asGeneralizedTime().getTime());
    Assert.assertEquals(TIME, seq.getObjectAt(UTC_TIME).asTime().getTime());
    Assert.assertEquals(TIME, seq.getObjectAt(GENERALIZED_TIME).asTime().getTime());
    Assert.assertEquals(1, seq.getObjectAt(SEQUENCE).asSequence().size());
    Assert.assertEquals(1, seq.getObjectAt(SET).asSet().size());
    Assert.assertSame(seq, seq.asSequence());

    Asn1Primitive intObj = seq.getObjectAt(INTEGER);
    Assert.assertThrows(CodecException.class, intObj::asNull);
    Assert.assertThrows(CodecException.class, intObj::asBoolean);
    Assert.assertThrows(CodecException.class, intObj::asEnumerated);
    Assert.assertThrows(CodecException.class, intObj::asOctetString);
    Assert.assertThrows(CodecException.class, intObj::asBitString);
    Assert.assertThrows(CodecException.class, intObj::asOid);
    Assert.assertThrows(CodecException.class, intObj::asRelativeOid);
    Assert.assertThrows(CodecException.class, intObj::asPrintableString);
    Assert.assertThrows(CodecException.class, intObj::asUtf8String);
    Assert.assertThrows(CodecException.class, intObj::asIA5String);
    Assert.assertThrows(CodecException.class, intObj::asBmpString);
    Assert.assertThrows(CodecException.class, intObj::asVisibleString);
    Assert.assertThrows(CodecException.class, intObj::asUtcTime);
    Assert.assertThrows(CodecException.class, intObj::asGeneralizedTime);
    Assert.assertThrows(CodecException.class, intObj::asTime);
    Assert.assertThrows(CodecException.class, intObj::asSequence);
    Assert.assertThrows(CodecException.class, intObj::asSet);
    Assert.assertThrows(CodecException.class, intObj::asTagged);
    Assert.assertThrows(CodecException.class, seq.getObjectAt(BOOLEAN)::asInteger);
  }

  @Test
  public void testTaggedDer() throws Exception {
    for (boolean explicit : new boolean[] {true, false}) {
      ASN1Encodable[] values = bcValues();
      ASN1EncodableVector v = new ASN1EncodableVector();
      for (int i = 0; i < values.length; i++) {
        v.add(new DERTaggedObject(explicit, i, values[i]));
      }
      byte[] encoded = new DERSequence(v).getEncoded();
      Asn1Sequence seq = Asn1Sequence.fromEncoded(encoded);
      Assert.assertArrayEquals(encoded, seq.getEncoded());
      assertTaggedAccess(seq, explicit);
    }
  }

  @Test
  public void testTaggedBerIndefiniteLength() throws Exception {
    // explicit: the tagged objects have indefinite length.
    ASN1Encodable[] values = bcValues();
    ASN1EncodableVector v = new ASN1EncodableVector();
    for (int i = 0; i < values.length; i++) {
      v.add(new BERTaggedObject(true, i, values[i]));
    }
    byte[] encoded = new BERSequence(v).getEncoded(ASN1Encoding.BER);
    Asn1Sequence seq = Asn1Sequence.fromEncoded(encoded);
    assertTaggedAccess(seq, true);
    // DER re-encoding equals BouncyCastle's DER encoding.
    Assert.assertArrayEquals(new BERSequence(v).getEncoded(ASN1Encoding.DER), seq.getEncoded());

    // implicit SEQUENCE and constructed OCTET STRING with indefinite length.
    ASN1OctetString pieces = new BEROctetString(new ASN1OctetString[] {
        new DEROctetString(new byte[] {1, 2}), new DEROctetString(new byte[] {3})});
    byte[] encoded2 = new BERSequence(new ASN1Encodable[] {
        new BERTaggedObject(false, 0, new BERSequence(new ASN1Integer(7))),
        new BERTaggedObject(false, 1, pieces),
        new BERTaggedObject(true, 2, new BERSequence(new ASN1Integer(8)))
    }).getEncoded(ASN1Encoding.BER);
    Asn1Sequence seq2 = Asn1Sequence.fromEncoded(encoded2);
    Assert.assertEquals(BigInteger.valueOf(7),
        seq2.getSequenceTaggedAt(0, false).getIntegerAt(0).getValue());
    Assert.assertArrayEquals(new byte[] {1, 2, 3},
        seq2.getOctetStringTaggedAt(1, false).getOctets());
    Assert.assertEquals(BigInteger.valueOf(8),
        seq2.getSequenceTaggedAt(2, true).getIntegerAt(0).getValue());
    // an INTEGER is always primitive: a constructed IMPLICIT [0] cannot be an INTEGER, although
    // it contains exactly one INTEGER.
    Assert.assertThrows(CodecException.class, () -> seq2.getIntegerTaggedAt(0, false));
    Assert.assertThrows(CodecException.class, () -> seq2.getIntegerTaggedAt(2, true));
    Assert.assertFalse(seq2.toString().isEmpty());
  }

  @Test
  public void testTaggedInMemory() throws Exception {
    // built by xipki, compared with BouncyCastle
    Asn1TaggedObject explicit = Asn1TaggedObject.newExplicit(3, new Asn1Integer(-5));
    Asn1TaggedObject implicit = Asn1TaggedObject.newImplicit(4, new Asn1Utf8String("x"));
    Assert.assertArrayEquals(new DERTaggedObject(true, 3, new ASN1Integer(-5)).getEncoded(),
        explicit.getEncoded());
    Assert.assertArrayEquals(new DERTaggedObject(false, 4, new DERUTF8String("x")).getEncoded(),
        implicit.getEncoded());
    Assert.assertTrue(explicit.isConstructed());
    Assert.assertFalse(implicit.isConstructed());

    Assert.assertEquals(BigInteger.valueOf(-5), explicit.getExplicitIntegerBase().getValue());
    Assert.assertEquals(new Asn1Integer(-5), explicit.getExplicitBase());
    Assert.assertEquals("x", implicit.getImplicitUTF8StringBase().getString());

    // EXPLICIT is not IMPLICIT, and vice versa
    Assert.assertThrows(CodecException.class, explicit::getImplicitIntegerBase);
    Assert.assertThrows(CodecException.class, implicit::getExplicitUTF8StringBase);
    Assert.assertThrows(CodecException.class, implicit::getExplicitBase);
    Assert.assertThrows(CodecException.class, implicit::getExplicitTaggedBase);
    // wrong base types
    Assert.assertThrows(CodecException.class, explicit::getExplicitBooleanBase);
    Assert.assertThrows(CodecException.class, implicit::getImplicitIntegerBase);
    // the base is not tagged
    Assert.assertThrows(CodecException.class, explicit::getExplicitTaggedBase);

    // nested
    Asn1TaggedObject nested = Asn1TaggedObject.newExplicit(1, explicit);
    Assert.assertEquals(explicit, nested.getExplicitTaggedBase());
    Assert.assertThrows(CodecException.class, nested::getExplicitIntegerBase);
    Asn1TaggedObject decodedNested = Asn1TaggedObject.fromEncoded(nested.getEncoded());
    Assert.assertEquals(nested, decodedNested);
    Assert.assertEquals(nested.hashCode(), decodedNested.hashCode());
    Assert.assertEquals(BigInteger.valueOf(-5),
        decodedNested.getExplicitTaggedBase().getExplicitIntegerBase().getValue());

    // re-tag the implicit content
    Asn1TaggedObject retagged = implicit.getImplicitTaggedObjectBase(9);
    Assert.assertEquals(9, retagged.getTagNo());
    Assert.assertEquals("x", retagged.getImplicitUTF8StringBase().getString());

    // equality
    Assert.assertEquals(explicit, Asn1TaggedObject.newExplicit(3, new Asn1Integer(-5)));
    Assert.assertNotEquals(explicit, Asn1TaggedObject.newImplicit(3, new Asn1Integer(-5)));
    Assert.assertNotEquals(explicit, Asn1TaggedObject.newExplicit(2, new Asn1Integer(-5)));
    Assert.assertNotEquals(explicit, new Asn1Integer(-5));
    Assert.assertFalse(explicit.toString().isEmpty());
    Assert.assertFalse(implicit.toString().isEmpty());
  }

  @Test
  public void testTaggedAtWithExpectedTagNo() throws Exception {
    Asn1Sequence seq = Asn1Sequence.fromEncoded(new DERSequence(
        new DERTaggedObject(true, 5, new ASN1Integer(1))).getEncoded());
    Assert.assertEquals(5, seq.getTaggedAt(0, 5).getTagNo());
    Assert.assertThrows(CodecException.class, () -> seq.getTaggedAt(0, 6));
    Assert.assertTrue(seq.isTaggedAt(0, 5));
    Assert.assertTrue(seq.isNotTaggedAt(0, 6));
    Assert.assertEquals(new Asn1Integer(1), seq.getObjectOfExplicitTaggedAt(0));
  }

  @Test
  public void testToTypedLists() throws Exception {
    Asn1Sequence ints = new Asn1Sequence(List.of(new Asn1Integer(1), new Asn1Integer(2)));
    Assert.assertEquals(2, ints.toIntegers().size());
    Asn1Sequence utf8s = new Asn1Sequence(List.of(new Asn1Utf8String("a")));
    Assert.assertEquals("a", utf8s.toUtf8Strings().get(0).getString());
    Asn1Sequence octets = new Asn1Sequence(List.of(new Asn1OctetString(new byte[] {1})));
    Assert.assertArrayEquals(new byte[] {1}, octets.toOctetStrings().get(0).getOctets());

    // a decoded sequence with elements of another type is rejected.
    Asn1Sequence mixed = Asn1Sequence.fromEncoded(
        new DERSequence(new ASN1Encodable[] {new ASN1Integer(1), DERNull.INSTANCE}).getEncoded());
    Assert.assertThrows(CodecException.class, mixed::toIntegers);
    Assert.assertThrows(CodecException.class, mixed::toUtf8Strings);
    Assert.assertThrows(CodecException.class, mixed::toOctetStrings);
  }

  @Test
  public void testReadAsn1Object() throws Exception {
    byte[] encoded = new ASN1Integer(5).getEncoded();
    Assert.assertEquals(new Asn1Integer(5), Asn1Util.readAsn1Object(encoded));
    Assert.assertEquals(new Asn1Integer(5),
        Asn1Util.readAsn1Object(new java.io.ByteArrayInputStream(encoded)));
    Assert.assertEquals(new Asn1Integer(5), Asn1Util.readAsn1Object(2, encoded));
    Assert.assertEquals(new Asn1Integer(5),
        Asn1Util.readAsn1Object(2, new java.io.ByteArrayInputStream(encoded)));

    byte[] trailing = {2, 1, 5, 0};
    Assert.assertThrows(CodecException.class, () -> Asn1Util.readAsn1Object(trailing));
    Assert.assertThrows(CodecException.class, () -> Asn1Util.readAsn1Object(2, trailing));
    // wrong tag
    Assert.assertThrows(CodecException.class, () -> Asn1Util.readAsn1Object(4, encoded));

    byte[] tagged = new DERTaggedObject(true, 1, new ASN1Integer(5)).getEncoded();
    Assert.assertEquals(1, Asn1Util.readAsn1Tagged(tagged).getTagNo());
    Assert.assertEquals(1,
        Asn1Util.readAsn1Tagged(new java.io.ByteArrayInputStream(tagged)).getTagNo());
    byte[] taggedTrailing = new byte[tagged.length + 1];
    System.arraycopy(tagged, 0, taggedTrailing, 0, tagged.length);
    Assert.assertThrows(CodecException.class, () -> Asn1Util.readAsn1Tagged(taggedTrailing));
    Assert.assertThrows(CodecException.class, () -> Asn1Util.readAsn1Tagged(encoded));

    Asn1Util.checkSequenceEnd(2, 2);
    Assert.assertThrows(CodecException.class, () -> Asn1Util.checkSequenceEnd(1, 2));
  }

  private static void assertTaggedAccess(AbstractAsn1Collection seq, boolean explicit)
      throws CodecException {
    String desc = explicit ? "EXPLICIT" : "IMPLICIT";
    for (int i = 0; i < 17; i++) {
      Assert.assertTrue(desc, seq.isTaggedAt(i));
      Assert.assertTrue(desc, seq.isTaggedAt(i, i));
    }

    Assert.assertTrue(desc, seq.getBooleanTaggedAt(BOOLEAN, explicit).isTrue());
    Assert.assertEquals(desc, BigInteger.valueOf(-5),
        seq.getIntegerTaggedAt(INTEGER, explicit).getValue());
    Assert.assertThrows(desc, CodecException.class,
        () -> seq.getNonNegativeIntegerTaggedAt(INTEGER, explicit));
    Assert.assertEquals(desc, 3, seq.getEnumeratedTaggedAt(ENUMERATED, explicit).getValue());
    Assert.assertArrayEquals(desc, new byte[] {1, 2},
        seq.getOctetStringTaggedAt(OCTET_STRING, explicit).getOctets());
    Asn1BitString bs = seq.getBitStringTaggedAt(BIT_STRING, explicit);
    Assert.assertEquals(desc, 7, bs.getUnusedBits());
    Assert.assertTrue(desc, bs.isBitSet(0));
    Assert.assertEquals(desc, "1.2.840.113549", seq.getOidTaggedAt(OID, explicit).getId());
    Assert.assertEquals(desc, "8.571",
        seq.getRelativeOidTaggedAt(RELATIVE_OID, explicit).getId());
    Assert.assertEquals(desc, "ü水", seq.getUtf8StringTaggedAt(UTF8, explicit).getString());
    Assert.assertEquals(desc, "Ab 1",
        seq.getPrintableStringTaggedAt(PRINTABLE, explicit).getString());
    Assert.assertEquals(desc, "a@b.c", seq.getIA5StringTaggedAt(IA5, explicit).getString());
    Assert.assertEquals(desc, "水", seq.getBMPStringTaggedAt(BMP, explicit).getString());
    Assert.assertEquals(desc, "vis", seq.getVisibleStringTaggedAt(VISIBLE, explicit).getString());
    Assert.assertEquals(desc, TIME, seq.getUtcTimeTaggedAt(UTC_TIME, explicit).getTime());
    Assert.assertEquals(desc, TIME,
        seq.getGeneralizedTimeTaggedAt(GENERALIZED_TIME, explicit).getTime());
    Assert.assertEquals(desc, 1, seq.getSequenceTaggedAt(SEQUENCE, explicit).size());
    Assert.assertEquals(desc, 1, seq.getSetTaggedAt(SET, explicit).size());

    // the accessors of the tagged object itself
    Asn1TaggedObject[] t = new Asn1TaggedObject[17];
    for (int i = 0; i < t.length; i++) {
      t[i] = seq.getTaggedAt(i);
      Assert.assertFalse(desc, t[i].toString().isEmpty());
    }

    if (explicit) {
      Assert.assertTrue(desc, t[BOOLEAN].getExplicitBooleanBase().isTrue());
      Assert.assertEquals(desc, BigInteger.valueOf(-5),
          t[INTEGER].getExplicitIntegerBase().getValue());
      Assert.assertEquals(desc, 3, t[ENUMERATED].getExplicitEnumeratedBase().getValue());
      Assert.assertArrayEquals(desc, new byte[] {1, 2},
          t[OCTET_STRING].getExplicitOctetStringBase().getOctets());
      Assert.assertEquals(desc, 7, t[BIT_STRING].getExplicitBitStringBase().getUnusedBits());
      Assert.assertEquals(desc, "1.2.840.113549", t[OID].getExplicitOidBase().getId());
      Assert.assertEquals(desc, "8.571", t[RELATIVE_OID].getExplicitRelativeOidBase().getId());
      Assert.assertEquals(desc, "ü水", t[UTF8].getExplicitUTF8StringBase().getString());
      Assert.assertEquals(desc, "Ab 1",
          t[PRINTABLE].getExplicitPrintableStringBase().getString());
      Assert.assertEquals(desc, "a@b.c", t[IA5].getExplicitIA5StringBase().getString());
      Assert.assertEquals(desc, "水", t[BMP].getExplicitBmpStringBase().getString());
      Assert.assertEquals(desc, "vis", t[VISIBLE].getExplicitVisibleStringBase().getString());
      Assert.assertEquals(desc, TIME, t[UTC_TIME].getExplicitUtcTimeBase().getTime());
      Assert.assertEquals(desc, TIME,
          t[GENERALIZED_TIME].getExplicitGeneralizedTimeBase().getTime());
      Assert.assertEquals(desc, 1, t[SEQUENCE].getExplicitSequenceBase().size());
      Assert.assertEquals(desc, 1, t[SET].getExplicitSetBase().size());
      Assert.assertSame(desc, Asn1Null.INSTANCE, t[NULL].getExplicitNullBase());
      Assert.assertEquals(desc, TIME, seq.getTimeExplicitTaggedAt(UTC_TIME).getTime());
      Assert.assertEquals(desc, TIME, seq.getTimeExplicitTaggedAt(GENERALIZED_TIME).getTime());
      Assert.assertThrows(desc, CodecException.class, () -> seq.getTimeExplicitTaggedAt(INTEGER));

      // wrong base types
      Assert.assertThrows(desc, CodecException.class, t[BOOLEAN]::getExplicitIntegerBase);
      Assert.assertThrows(desc, CodecException.class, t[INTEGER]::getExplicitTaggedBase);
      Assert.assertThrows(desc, CodecException.class,
          () -> seq.getIntegerTaggedAt(BOOLEAN, true));
      Assert.assertThrows(desc, CodecException.class,
          () -> seq.getUtf8StringTaggedAt(IA5, true));
      Assert.assertEquals(desc, new Asn1Oid("1.2.840.113549"), t[OID].getExplicitBase());
    } else {
      Assert.assertTrue(desc, t[BOOLEAN].getImplicitBooleanBase().isTrue());
      Assert.assertEquals(desc, BigInteger.valueOf(-5),
          t[INTEGER].getImplicitIntegerBase().getValue());
      Assert.assertEquals(desc, 3, t[ENUMERATED].getImplicitEnumeratedBase().getValue());
      Assert.assertArrayEquals(desc, new byte[] {1, 2},
          t[OCTET_STRING].getImplicitOctetStringBase().getOctets());
      Assert.assertEquals(desc, 7, t[BIT_STRING].getImplicitBitStringBase().getUnusedBits());
      Assert.assertEquals(desc, "1.2.840.113549", t[OID].getImplicitOidBase().getId());
      Assert.assertEquals(desc, "8.571", t[RELATIVE_OID].getImplicitRelativeOidBase().getId());
      Assert.assertEquals(desc, "ü水", t[UTF8].getImplicitUTF8StringBase().getString());
      Assert.assertEquals(desc, "Ab 1",
          t[PRINTABLE].getImplicitPrintableStringBase().getString());
      Assert.assertEquals(desc, "a@b.c", t[IA5].getImplicitIA5StringBase().getString());
      Assert.assertEquals(desc, "水", t[BMP].getImplicitBmpStringBase().getString());
      Assert.assertEquals(desc, "vis", t[VISIBLE].getImplicitVisibleStringBase().getString());
      Assert.assertEquals(desc, TIME, t[UTC_TIME].getImplicitUtcTimeBase().getTime());
      Assert.assertEquals(desc, TIME,
          t[GENERALIZED_TIME].getImplicitGeneralizedTimeBase().getTime());
      Assert.assertEquals(desc, 1, t[SEQUENCE].getImplicitSequenceBase().size());
      Assert.assertEquals(desc, 1, t[SET].getImplicitSetBase().size());
      Assert.assertSame(desc, Asn1Null.INSTANCE, t[NULL].getImplicitNullBase());
      Assert.assertEquals(desc, new Asn1Integer(-5), seq.getObjectOfImplicitTaggedAt(INTEGER, 2));
    }
  }

}
