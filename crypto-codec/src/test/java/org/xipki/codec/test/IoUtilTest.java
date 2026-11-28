// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.codec.test;

import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.xipki.codec.util.IoUtil;

import java.io.ByteArrayInputStream;
import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;

/**
 * IoUtil test.
 *
 * @author Lijun Liao (xipki)
 */
public class IoUtilTest {

  @Rule
  public TemporaryFolder tmp = new TemporaryFolder();

  @Test
  public void testPaths() {
    Assert.assertTrue(IoUtil.isAbsolutePath("/etc/x"));
    Assert.assertTrue(IoUtil.isAbsolutePath("C:\\x"));
    Assert.assertTrue(IoUtil.isAbsolutePath("C:/x"));
    Assert.assertFalse(IoUtil.isAbsolutePath("x/y"));
    Assert.assertFalse(IoUtil.isAbsolutePath("x/y:z"));

    Assert.assertEquals(IoUtil.USER_HOME + "/a", IoUtil.expandFilepath("~/a"));
    Assert.assertEquals("a/b", IoUtil.expandFilepath("a/b"));
    Assert.assertThrows(IllegalArgumentException.class, () -> IoUtil.expandFilepath(""));
    File f = new File("a/b");
    Assert.assertSame(f, IoUtil.expandFilepath(f));
    Assert.assertEquals(new File(IoUtil.USER_HOME + "/a"), IoUtil.expandFilepath(new File("~/a")));

    Assert.assertEquals("a/b", IoUtil.resolvePath(null, "a/b"));
    Assert.assertEquals("/a/b", IoUtil.resolvePath("/base", "/a/b"));
    Assert.assertEquals(Paths.get("/base", "a/b").toString(), IoUtil.resolvePath("/base", "a/b"));
    Assert.assertEquals(IoUtil.USER_HOME + "/a", IoUtil.resolvePath("/base", "~/a"));
    Assert.assertSame(f, IoUtil.resolvePath(null, f));
    Assert.assertEquals(new File("/base/a/b"), IoUtil.resolvePath("/base", f));
  }

  @Test
  public void testSaveReadDelete() throws Exception {
    String base = tmp.getRoot().getPath();
    byte[] content = "hello".getBytes(StandardCharsets.UTF_8);

    // the parent directories are created
    IoUtil.save(base, "sub/dir/a.txt", content);
    File file = new File(base, "sub/dir/a.txt");
    Assert.assertTrue(file.isFile());
    Assert.assertArrayEquals(content, IoUtil.read(base, "sub/dir/a.txt"));
    Assert.assertArrayEquals(content, IoUtil.read(base, new File("sub/dir/a.txt")));
    Assert.assertArrayEquals(content, IoUtil.read(file));
    Assert.assertArrayEquals(content, IoUtil.read(file.getPath()));

    IoUtil.save(file.getPath(), "world".getBytes(StandardCharsets.UTF_8)); // overwrite
    Assert.assertEquals("world", new String(IoUtil.read(file), StandardCharsets.UTF_8));

    IoUtil.saveOmitException(new File(base, "b.txt").getPath(), content);
    Assert.assertTrue(new File(base, "b.txt").isFile());
    // parent is a file: the exception is omitted
    IoUtil.saveOmitException(new File(base, "b.txt/c.txt").getPath(), content);

    Assert.assertTrue(IoUtil.deleteFile(base, "sub/dir/a.txt"));
    Assert.assertFalse(file.exists());
    // deleting a non-existing file succeeds
    Assert.assertTrue(IoUtil.deleteFile(file));
    Assert.assertTrue(IoUtil.deleteFile(new File(base, "b.txt").getPath()));
    IoUtil.deleteFile0(new File(base, "b.txt"));

    Assert.assertThrows(IOException.class, () -> IoUtil.read(new File(base, "missing")));
  }

  @Test
  public void testDirectories() throws Exception {
    File root = tmp.getRoot();
    File src = new File(root, "src");
    IoUtil.mkdirs(new File(src, "x/y"));
    IoUtil.mkdirs(src); // already exists
    IoUtil.save(new File(src, "x/y/f1"), new byte[] {1});
    IoUtil.save(new File(src, "f2"), new byte[] {2, 2});

    File regularFile = new File(src, "f2");
    Assert.assertThrows(IOException.class, () -> IoUtil.mkdirs(regularFile));

    File dest = new File(root, "dest");
    IoUtil.copyDirectory(src, dest);
    Assert.assertArrayEquals(new byte[] {1}, IoUtil.read(new File(dest, "x/y/f1")));
    Assert.assertArrayEquals(new byte[] {2, 2}, IoUtil.read(new File(dest, "f2")));

    File copy = new File(root, "f2.copy");
    IoUtil.copyFile(regularFile, copy, true);
    Assert.assertEquals(regularFile.lastModified(), copy.lastModified());
    Assert.assertThrows(IOException.class, () -> IoUtil.copyFile(regularFile, dest, false));
    Assert.assertThrows(IOException.class, () -> IoUtil.copyDirectory(regularFile, dest));

    File renamed = new File(root, "f2.renamed");
    IoUtil.renameTo(copy, renamed);
    Assert.assertTrue(renamed.isFile());
    Assert.assertThrows(IOException.class, () -> IoUtil.renameTo(copy, renamed));

    Assert.assertTrue(IoUtil.deleteDir(dest));
    Assert.assertFalse(dest.exists());
    Assert.assertTrue(IoUtil.deleteDir(root.getPath(), new File("src")));
    Assert.assertFalse(src.exists());
    // deleting a non-existing directory succeeds
    IoUtil.deleteDirectory(src);
  }

  @Test
  public void testReadLastNonBlankLine() throws Exception {
    assertLastLine("", "");
    assertLastLine("x", "x");
    assertLastLine("abc", "abc");
    assertLastLine("a\nb", "b");
    assertLastLine("a\nb\n", "b");
    assertLastLine("a\nbc\n\n\n", "bc");
    assertLastLine("\n\n", "");
  }

  @Test
  public void testStreams() throws Exception {
    InputStream in = new ByteArrayInputStream(new byte[] {1, 2, 3, 4, 5});
    Assert.assertArrayEquals(new byte[] {1, 2}, IoUtil.readExactBytes(in, 2));
    byte[] out = new byte[4];
    IoUtil.readExactBytes(in, out, 1, 2);
    Assert.assertArrayEquals(new byte[] {0, 3, 4, 0}, out);
    Assert.assertThrows(IOException.class, () -> IoUtil.readExactBytes(in, 2));

    Assert.assertArrayEquals(new byte[] {1, 2},
        IoUtil.readAllBytes(new ByteArrayInputStream(new byte[] {1, 2})));

    boolean[] closed = {false};
    InputStream closable = new ByteArrayInputStream(new byte[] {7}) {
      @Override
      public void close() {
        closed[0] = true;
      }
    };
    Assert.assertArrayEquals(new byte[] {7}, IoUtil.readAllBytesAndClose(closable));
    Assert.assertTrue(closed[0]);

    IoUtil.closeQuietly(null);
    Closeable failing = () -> {
      throw new IOException("ignored");
    };
    IoUtil.closeQuietly(failing);
  }

  private void assertLastLine(String content, String expected) throws IOException {
    File file = tmp.newFile();
    IoUtil.save(file, content.getBytes(StandardCharsets.UTF_8));
    Assert.assertEquals("content '" + content.replace("\n", "\\n") + "'",
        expected, IoUtil.readLastNonBlankLine(file));
  }

}
