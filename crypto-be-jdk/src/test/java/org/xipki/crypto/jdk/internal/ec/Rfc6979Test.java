// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.crypto.jdk.internal.ec;

import org.bouncycastle.asn1.nist.NISTNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.bouncycastle.asn1.teletrust.TeleTrusTNamedCurves;
import org.bouncycastle.crypto.Digest;
import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.x509.DssSigValue;
import org.xipki.crypto.jdk.internal.Primitives;
import org.xipki.crypto.jdk.internal.XiPKIProvider;
import org.xipki.crypto.jdk.internal.ec.math.EcCurve;
import org.xipki.crypto.jdk.internal.ec.math.ModN;

import javax.crypto.Mac;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECPrivateKeySpec;

/**
 * Tests the deterministic ECDSA (RFC 6979) of {@link XiECDSASignatureSpi}: the vectors of
 * RFC 6979 A.2.5 to A.2.7, and the deterministic signatures of BouncyCastle on several curves
 * and hashes (the curve P-521 tests the bit shift of bits2int).
 *
 * @author Lijun Liao (xipki)
 */
public class Rfc6979Test {

  private static final Provider XI = new XiPKIProvider(new Primitives());

  private static final SecureRandom RND = new SecureRandom();

  // RFC 6979, A.2.5 to A.2.7: {curve, hash, message, k, r, s}.
  private static final String[][] RFC6979_VECTORS = {
      {"secp256r1", "SHA-256", "sample",
          "A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60",
          "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
          "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"},
      {"secp256r1", "SHA-384", "sample",
          "09F634B188CEFD98E7EC88B1AA9852D734D0BC272F7D2A47DECC6EBEB375AAD4",
          "0EAFEA039B20E9B42309FB1D89E213057CBF973DC0CFC8F129EDDDC800EF7719",
          "4861F0491E6998B9455193E34E7B0D284DDD7149A74B95B9261F13ABDE940954"},
      {"secp256r1", "SHA-512", "sample",
          "5FA81C63109BADB88C1F367B47DA606DA28CAD69AA22C4FE6AD7DF73A7173AA5",
          "8496A60B5E9B47C825488827E0495B0E3FA109EC4568FD3F8D1097678EB97F00",
          "2362AB1ADBE2B8ADF9CB9EDAB740EA6049C028114F2460F96554F61FAE3302FE"},
      {"secp256r1", "SHA-256", "test",
          "D16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0",
          "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
          "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083"},
      {"secp256r1", "SHA-384", "test",
          "16AEFFA357260B04B1DD199693960740066C1A8F3E8EDD79070AA914D361B3B8",
          "83910E8B48BB0C74244EBDF7F07A1C5413D61472BD941EF3920E623FBCCEBEB6",
          "8DDBEC54CF8CD5874883841D712142A56A8D0F218F5003CB0296B6B509619F2C"},
      {"secp256r1", "SHA-512", "test",
          "6915D11632ACA3C40D5D51C08DAF9C555933819548784480E93499000D9F0B7F",
          "461D93F31B6540894788FD206C07CFA0CC35F46FA3C91816FFF1040AD1581A04",
          "39AF9F15DE0DB8D97E72719C74820D304CE5226E32DEDAE67519E840D1194E55"},
      {"secp384r1", "SHA-256", "sample",
          "180AE9F9AEC5438A44BC159A1FCB277C7BE54FA20E7CF404B490650A8ACC414E37557234"
              + "2863C899F9F2EDF9747A9B60",
          "21B13D1E013C7FA1392D03C5F99AF8B30C570C6F98D4EA8E354B63A21D3DAA33BDE1E888"
              + "E63355D92FA2B3C36D8FB2CD",
          "F3AA443FB107745BF4BD77CB3891674632068A10CA67E3D45DB2266FA7D1FEEBEFDC63EC"
              + "CD1AC42EC0CB8668A4FA0AB0"},
      {"secp384r1", "SHA-384", "sample",
          "94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA87A555FD56D10FBCA2907E3E8"
              + "3BA95368623B8C4686915CF9",
          "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A64815"
              + "2E44ACF96E36DD1E80FABE46",
          "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145"
              + "786E679E7B82C71A38628AC8"},
      {"secp384r1", "SHA-512", "sample",
          "92FC3C7183A883E24216D1141F1A8976C5B0DD797DFA597E3D7B32198BD35331A4E96653"
              + "2593A52980D0E3AAA5E10EC3",
          "ED0959D5880AB2D869AE7F6C2915C6D60F96507F9CB3E047C0046861DA4A799CFE30F35C"
              + "C900056D7C99CD7882433709",
          "512C8CCEEE3890A84058CE1E22DBC2198F42323CE8ACA9135329F03C068E5112DC7CC3EF"
              + "3446DEFCEB01A45C2667FDD5"},
      {"secp384r1", "SHA-256", "test",
          "0CFAC37587532347DC3389FDC98286BBA8C73807285B184C83E62E26C401C0FAA48DD070"
              + "BA79921A3457ABFF2D630AD7",
          "6D6DEFAC9AB64DABAFE36C6BF510352A4CC27001263638E5B16D9BB51D451559F918EEDA"
              + "F2293BE5B475CC8F0188636B",
          "2D46F3BECBCC523D5F1A1256BF0C9B024D879BA9E838144C8BA6BAEB4B53B47D51AB373F"
              + "9845C0514EEFB14024787265"},
      {"secp384r1", "SHA-384", "test",
          "015EE46A5BF88773ED9123A5AB0807962D193719503C527B031B4C2D225092ADA71F4A45"
              + "9BC0DA98ADB95837DB8312EA",
          "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0"
              + "812998DA8F1DD3CA3CF023DB",
          "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F04"
              + "0649A667BF3B828246BAA5A5"},
      {"secp384r1", "SHA-512", "test",
          "3780C4F67CB15518B6ACAE34C9F83568D2E12E47DEAB6C50A4E4EE5319D1E8CE0E2CC8A1"
              + "36036DC4B9C00E6888F66B6C",
          "A0D5D090C9980FAF3C2CE57B7AE951D31977DD11C775D314AF55F76C676447D06FB6495C"
              + "D21B4B6E340FC236584FB277",
          "976984E59B4C77B0E8E4460DCA3D9F20E07B9BB1F63BEEFAF576F6B2E8B224634A2092CD"
              + "3792E0159AD9CEE37659C736"},
      {"secp521r1", "SHA-256", "sample",
          "0EDF38AFCAAECAB4383358B34D67C9F2216C8382AAEA44A3DAD5FDC9C32575761793FEF2"
              + "4EB0FC276DFC4F6E3EC476752F043CF01415387470BCBD8678ED2C7E1A0",
          "1511BB4D675114FE266FC4372B87682BAECC01D3CC62CF2303C92B3526012659D16876E2"
              + "5C7C1E57648F23B73564D67F61C6F14D527D54972810421E7D87589E1A7",
          "04A171143A83163D6DF460AAF61522695F207A58B95C0644D87E52AA1A347916E4F7A729"
              + "30B1BC06DBE22CE3F58264AFD23704CBB63B29B931F7DE6C9D949A7ECFC"},
      {"secp521r1", "SHA-384", "sample",
          "1546A108BC23A15D6F21872F7DED661FA8431DDBD922D0DCDB77CC878C8553FFAD064C95"
              + "A920A750AC9137E527390D2D92F153E66196966EA554D9ADFCB109C4211",
          "1EA842A0E17D2DE4F92C15315C63DDF72685C18195C2BB95E572B9C5136CA4B4B576AD71"
              + "2A52BE9730627D16054BA40CC0B8D3FF035B12AE75168397F5D50C67451",
          "1F21A3CEE066E1961025FB048BD5FE2B7924D0CD797BABE0A83B66F1E35EEAF5FDE143FA"
              + "85DC394A7DEE766523393784484BDF3E00114A1C857CDE1AA203DB65D61"},
      {"secp521r1", "SHA-512", "sample",
          "1DAE2EA071F8110DC26882D4D5EAE0621A3256FC8847FB9022E2B7D28E6F10198B1574FD"
              + "D03A9053C08A1854A168AA5A57470EC97DD5CE090124EF52A2F7ECBFFD3",
          "0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F174E25A1E"
              + "E9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA",
          "0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF282623EAA"
              + "63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A"},
      {"secp521r1", "SHA-256", "test",
          "01DE74955EFAABC4C4F17F8E84D881D1310B5392D7700275F82F145C61E843841AF09035"
              + "BF7A6210F5A431A6A9E81C9323354A9E69135D44EBD2FCAA7731B909258",
          "00E871C4A14F993C6C7369501900C4BC1E9C7B0B4BA44E04868B30B41D8071042EB28C4C"
              + "250411D0CE08CD197E4188EA4876F279F90B3D8D74A3C76E6F1E4656AA8",
          "0CD52DBAA33B063C3A6CD8058A1FB0A46A4754B034FCC644766CA14DA8CA5CA9FDE00E88"
              + "C1AD60CCBA759025299079D7A427EC3CC5B619BFBC828E7769BCD694E86"},
      {"secp521r1", "SHA-384", "test",
          "1F1FC4A349A7DA9A9E116BFDD055DC08E78252FF8E23AC276AC88B1770AE0B5DCEB1ED14"
              + "A4916B769A523CE1E90BA22846AF11DF8B300C38818F713DADD85DE0C88",
          "14BEE21A18B6D8B3C93FAB08D43E739707953244FDBE924FA926D76669E7AC8C89DF62ED"
              + "8975C2D8397A65A49DCC09F6B0AC62272741924D479354D74FF6075578C",
          "133330865C067A0EAF72362A65E2D7BC4E461E8C8995C3B6226A21BD1AA78F0ED94FE536"
              + "A0DCA35534F0CD1510C41525D163FE9D74D134881E35141ED5E8E95B979"},
      {"secp521r1", "SHA-512", "test",
          "16200813020EC986863BEDFC1B121F605C1215645018AEA1A7B215A564DE9EB1B38A67AA"
              + "1128B80CE391C4FB71187654AAA3431027BFC7F395766CA988C964DC56D",
          "13E99020ABF5CEE7525D16B69B229652AB6BDF2AFFCAEF38773B4B7D08725F10CDB93482"
              + "FDCC54EDCEE91ECA4166B2A7C6265EF0CE2BD7051B7CEF945BABD47EE6D",
          "1FBD0013C674AA79CB39849527916CE301C66EA7CE8B80682786AD60F98F7E78A19CA69E"
              + "FF5C57400E3B3A0AD66CE0978214D13BAF4E9AC60752F7B155E2DE4DCE3"}};

  // RFC 6979, A.2.5 to A.2.7: the private keys {curve, x}.
  private static final String[][] RFC6979_KEYS = {
      {"secp256r1",
          "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721"},
      {"secp384r1",
          "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E"
              + "4C70A825F872C9EA60D2EDF5"},
      {"secp521r1",
          "0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB3"
              + "2F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538"}};

  @Test
  public void testRfc6979VectorsP256() throws Exception {
    // RFC 6979, A.2.5, ECDSA, 256 Bits (Prime Field), with SHA-256
    BigInteger x = new BigInteger(
        "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", 16);
    assertSignature("secp256r1", x, "sample",
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8");
    assertSignature("secp256r1", x, "test",
        "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
        "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083");
  }

  /**
   * All vectors of RFC 6979 A.2.5 to A.2.7 with SHA-256, SHA-384 and SHA-512: the nonce k of the
   * generator, and the signature (r, s) of the provider.
   */
  @Test
  public void testRfc6979VectorsAll() throws Exception {
    for (String[] v : RFC6979_VECTORS) {
      String curve = v[0];
      String hash = v[1];
      byte[] msg = v[2].getBytes(StandardCharsets.US_ASCII);
      String desc = curve + " " + hash + " " + v[2];
      BigInteger x = new BigInteger(privateKey(curve), 16);

      // the nonce k
      ModN modN = EcCurve.ofName(curve).scalarField();
      byte[] h1 = MessageDigest.getInstance(hash).digest(msg);
      XiECDSASignatureSpi.Rfc6979KGenerator kGen = new XiECDSASignatureSpi.Rfc6979KGenerator(
          Mac.getInstance("Hmac" + hash.replace("-", "")), modN,
          modN.toBytes(modN.fromBigInteger(x)), h1, null);
      Assert.assertEquals(desc, new BigInteger(v[3], 16), new BigInteger(1, kGen.nextK()));

      // the signature
      DssSigValue sig = DssSigValue.fromEncoded(sign(curve, x, hash, msg));
      Assert.assertEquals(desc, new BigInteger(v[4], 16), sig.r());
      Assert.assertEquals(desc, new BigInteger(v[5], 16), sig.s());
    }
  }

  private static String privateKey(String curve) {
    for (String[] k : RFC6979_KEYS) {
      if (k[0].equals(curve)) {
        return k[1];
      }
    }
    throw new IllegalArgumentException("no key for " + curve);
  }

  @Test
  public void testAgainstBouncyCastle() throws Exception {
    String[][] cases = {
        {"secp256r1", "SHA-1"}, {"secp256r1", "SHA-256"}, {"secp256r1", "SHA-512"},
        {"secp384r1", "SHA-256"}, {"secp384r1", "SHA-512"},
        {"secp521r1", "SHA-1"}, {"secp521r1", "SHA-256"}, {"secp521r1", "SHA-512"},
        {"brainpoolP256r1", "SHA-256"}, {"brainpoolP512r1", "SHA-512"}};
    for (String[] c : cases) {
      X9ECParameters bcParams = c[0].startsWith("brainpool")
          ? TeleTrusTNamedCurves.getByName(c[0])
          : NISTNamedCurves.getByName(nistName(c[0]));
      ECDomainParameters dom = new ECDomainParameters(bcParams);
      for (int i = 0; i < 20; i++) {
        BigInteger x = new BigInteger(dom.getN().bitLength() + 8, RND).mod(dom.getN());
        if (x.signum() == 0) {
          continue;
        }
        byte[] msg = new byte[1 + RND.nextInt(100)];
        RND.nextBytes(msg);

        ECDSASigner bc = new ECDSASigner(new HMacDSAKCalculator(bcDigest(c[1])));
        bc.init(true, new ECPrivateKeyParameters(x, dom));
        BigInteger[] rs = bc.generateSignature(MessageDigest.getInstance(c[1]).digest(msg));

        DssSigValue sig = DssSigValue.fromEncoded(sign(c[0], x, c[1], msg));
        String desc = c[0] + " " + c[1];
        Assert.assertEquals(desc, rs[0], sig.r());
        Assert.assertEquals(desc, rs[1], sig.s());
      }
    }
  }

  @Test
  public void testLeftmostBits() {
    for (int qlen : new int[] {160, 255, 256, 384, 521, 523}) {
      int rlen = (qlen + 7) / 8;
      for (int tlen : new int[] {rlen, rlen + 1, 64, 96}) {
        if (tlen * 8 < qlen) {
          continue;
        }
        for (int i = 0; i < 50; i++) {
          byte[] t = new byte[tlen];
          RND.nextBytes(t);
          byte[] expected = fixed(XiECDSASignatureSpi.Rfc6979KGenerator.bits2int(t, qlen), rlen);
          Assert.assertArrayEquals(qlen + "/" + tlen, expected,
              XiECDSASignatureSpi.Rfc6979KGenerator.leftmostBits(t, qlen, rlen));
        }
      }
    }
  }

  private static void assertSignature(String curve, BigInteger x, String msg, String r, String s)
      throws Exception {
    DssSigValue sig = DssSigValue.fromEncoded(
        sign(curve, x, "SHA-256", msg.getBytes(StandardCharsets.US_ASCII)));
    Assert.assertEquals(msg, new BigInteger(r, 16), sig.r());
    Assert.assertEquals(msg, new BigInteger(s, 16), sig.s());
  }

  private static byte[] sign(String curve, BigInteger x, String hash, byte[] msg)
      throws Exception {
    PrivateKey sk = KeyFactory.getInstance("EC", XI).generatePrivate(
        new ECPrivateKeySpec(x, EcCurve.ofName(curve).parameterSpec()));
    Signature signer = Signature.getInstance(hash.replace("-", "") + "WITHECDSA", XI);
    // no SecureRandom: deterministic, without additional data
    signer.initSign(sk);
    signer.update(msg);
    return signer.sign();
  }

  private static Digest bcDigest(String hash) {
    switch (hash) {
      case "SHA-1":
        return new SHA1Digest();
      case "SHA-256":
        return new SHA256Digest();
      default:
        return new SHA512Digest();
    }
  }

  private static String nistName(String secName) {
    switch (secName) {
      case "secp256r1":
        return "P-256";
      case "secp384r1":
        return "P-384";
      default:
        return "P-521";
    }
  }

  private static byte[] fixed(BigInteger v, int len) {
    byte[] b = v.toByteArray();
    byte[] r = new byte[len];
    int n = Math.min(b.length, len);
    System.arraycopy(b, b.length - n, r, len - n, n);
    return r;
  }

}
