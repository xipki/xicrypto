// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.codec.test.cbor;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborDiag;
import org.xipki.codec.exception.CodecException;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Tests that {@link CborDiag} prints deeply nested data, whose indentation exceeds the maximal
 * line length, and rejects too deeply nested data with {@link CodecException} instead of
 * {@link ArithmeticException} or {@link StackOverflowError}.
 *
 * @author Lijun Liao (xipki)
 */
public class CborDiagDepthTest {

  /**
   * levels nested arrays [[[ ... ]]] around the given innermost item.
   */
  private static byte[] nestedArrays(int levels, byte[] innermost) {
    byte[] b = Arrays.copyOf(new byte[levels], levels + innermost.length);
    Arrays.fill(b, 0, levels, (byte) 0x81); // array(1)
    System.arraycopy(innermost, 0, b, levels, innermost.length);
    return b;
  }

  private static String print(byte[] encoded) throws CodecException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    new CborDiag(encoded).print(out);
    return out.toString(StandardCharsets.UTF_8);
  }

  @Test
  public void deepIndentation() throws CodecException {
    // array(3) [byte string (40 bytes), text string (40 chars), tag(1) null]
    ByteArrayOutputStream inner = new ByteArrayOutputStream();
    inner.write(0x83);
    inner.write(0x58);
    inner.write(40);
    inner.writeBytes(new byte[40]);
    inner.write(0x78);
    inner.write(40);
    inner.writeBytes("a text with some words to split in lines".getBytes(StandardCharsets.UTF_8));
    inner.write(0xC1);
    inner.write(0xF6);

    // the indentation of the innermost items exceeds the maximal line length, the comments are
    // split to one char per line.
    String text = print(nestedArrays(CborDecoder.MAX_ENCODED_ITEM_DEPTH - 2, inner.toByteArray()));
    // the innermost null
    Assert.assertTrue(text, text.contains(" F6 "));
  }

  @Test
  public void nestedTooDeeply() {
    for (int levels : new int[] {CborDecoder.MAX_ENCODED_ITEM_DEPTH + 1, 100_000}) {
      byte[] encoded = nestedArrays(levels, new byte[] {(byte) 0xF6});
      CodecException ex = Assert.assertThrows(CodecException.class, () -> print(encoded));
      Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("nested too deeply"));
    }
  }

}
