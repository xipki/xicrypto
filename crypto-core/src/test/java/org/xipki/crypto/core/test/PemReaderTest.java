// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.crypto.core.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.crypto.core.pem.PemHeader;
import org.xipki.crypto.core.pem.PemObject;
import org.xipki.crypto.core.pem.PemReader;

import java.io.IOException;
import java.io.StringReader;
import java.util.Base64;
import java.util.List;

/**
 * PemReader test.
 *
 * @author Lijun Liao (xipki)
 */
public class PemReaderTest {

  private static final byte[] DATA1 = new byte[100];

  private static final byte[] DATA2 = {1, 2, 3};

  static {
    for (int i = 0; i < DATA1.length; i++) {
      DATA1[i] = (byte) i;
    }
  }

  @Test
  public void testMultipleObjects() throws Exception {
    String b64 = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(DATA1);
    String pem = "explanatory text before\n"
        + "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n"
        + "text between\n"
        + "-----BEGIN X509 CRL-----\n" + Base64.getEncoder().encodeToString(DATA2)
        + "\n-----END X509 CRL-----\n";

    try (PemReader reader = new PemReader(new StringReader(pem))) {
      PemObject o1 = reader.readPemObject();
      Assert.assertEquals("CERTIFICATE", o1.getType());
      Assert.assertArrayEquals(DATA1, o1.getContent());
      Assert.assertTrue(o1.getHeaders().isEmpty());

      PemObject o2 = reader.readPemObject();
      Assert.assertEquals("X509 CRL", o2.getType());
      Assert.assertArrayEquals(DATA2, o2.getContent());

      Assert.assertNull(reader.readPemObject());
    }
  }

  @Test
  public void testHeadersAndLineEndings() throws Exception {
    // RFC 1421 style headers, CRLF line endings, whitespace around the base64 lines
    String b64 = Base64.getEncoder().encodeToString(DATA1);
    String pem = "-----BEGIN RSA PRIVATE KEY-----\r\n"
        + "Proc-Type: 4,ENCRYPTED\r\n"
        + "DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\r\n"
        + "\r\n"
        + "  " + b64.substring(0, 40) + "  \r\n"
        + b64.substring(40) + "\r\n"
        + "-----END RSA PRIVATE KEY-----\r\n";

    try (PemReader reader = new PemReader(new StringReader(pem))) {
      PemObject o = reader.readPemObject();
      Assert.assertEquals("RSA PRIVATE KEY", o.getType());
      Assert.assertArrayEquals(DATA1, o.getContent());
      List<PemHeader> headers = o.getHeaders();
      Assert.assertEquals(2, headers.size());
      Assert.assertEquals(new PemHeader("Proc-Type", "4,ENCRYPTED"), headers.get(0));
      Assert.assertEquals("DEK-Info", headers.get(1).getName());
      Assert.assertEquals("AES-128-CBC,00112233445566778899AABBCCDDEEFF",
          headers.get(1).getValue());
    }
  }

  @Test
  public void testNoObject() throws Exception {
    for (String text : new String[] {"", "no PEM here\n",
        // not a valid BEGIN line
        "-----BEGIN CERTIFICATE\nAQID\n-----END CERTIFICATE-----\n"}) {
      try (PemReader reader = new PemReader(new StringReader(text))) {
        Assert.assertNull(text, reader.readPemObject());
      }
    }
  }

  /**
   * Found by CoreDecoderFuzzTest: invalid Base64 content gave an IllegalArgumentException.
   */
  @Test
  public void testInvalidBase64() throws Exception {
    for (String body : new String[] {"AQ=D", "A", "AQID!", "AQ==AQ=="}) {
      String pem = "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n";
      try (PemReader reader = new PemReader(new StringReader(pem))) {
        Assert.assertThrows(body, IOException.class, reader::readPemObject);
      }
    }
  }

  @Test
  public void testMissingEnd() throws Exception {
    String pem = "-----BEGIN CERTIFICATE-----\nAQID\n";
    try (PemReader reader = new PemReader(new StringReader(pem))) {
      Assert.assertThrows(IOException.class, reader::readPemObject);
    }

    // the END line of another type is not the end of this object: read until EOF
    String mismatched = "-----BEGIN CERTIFICATE-----\nAQID\n-----END X509 CRL-----\n";
    try (PemReader reader = new PemReader(new StringReader(mismatched))) {
      Assert.assertThrows(IOException.class, reader::readPemObject);
    }
  }

}
