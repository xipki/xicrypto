// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.codec.test;

import org.junit.Assert;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonBuilder;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.VariableResolver;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * JSON test: JsonMap, JsonList, JsonBuilder and JsonParser.
 *
 * @author Lijun Liao (xipki)
 */
public class JsonCodecTest {

  private enum Color {
    RED, GREEN, BLUE
  }

  @Rule
  public TemporaryFolder tmp = new TemporaryFolder();

  @Test
  public void testMapRoundTrip() throws Exception {
    Instant time = Instant.parse("2026-01-02T03:04:05Z");
    Map<String, String> strMap = new LinkedHashMap<>();
    strMap.put("k1", "v1");
    strMap.put("k2", null); // ignored

    JsonMap map = new JsonMap()
        .put("str", "text")
        .put("long", 1234567890123L)
        .put("int", -7)
        .put("bool", true)
        .put("time", time)
        .put("bytes", new byte[] {1, 2, 3})
        .put("bigint", BigInteger.valueOf(-256))
        .put("strs", new String[] {"a", null, "b"})
        .put("longs", new long[] {1, -2})
        .put("ints", new int[] {3, 4})
        .putEnum("enum", Color.GREEN)
        .putEnums("enums", List.of(Color.BLUE, Color.RED))
        .putEnums("sortedEnums", List.of(Color.RED, Color.BLUE), true)
        .putStrings("strList", List.of("y", "x"))
        .putStrings("sortedStrs", Arrays.asList("y", null, "x"), true)
        .putBytesCol("bytesList", List.of(new byte[] {9}, new byte[] {8, 7}))
        .putStringMap("strMap", strMap)
        .put("sub", new JsonMap().put("x", 1))
        .put("subs", new JsonMap[] {new JsonMap().put("y", 2), null});

    for (String json : new String[] {JsonBuilder.toJson(map), JsonBuilder.toPrettyJson(map)}) {
      JsonMap m = JsonParser.parseMap(json, false);
      Assert.assertEquals(map.getKeys(), m.getKeys());

      Assert.assertEquals("text", m.getNnString("str"));
      Assert.assertEquals(1234567890123L, m.getNnLong("long"));
      Assert.assertEquals(-7, m.getNnInt("int"));
      Assert.assertTrue(m.getNnBool("bool"));
      Assert.assertEquals(time, m.getNnInstant("time"));
      Assert.assertArrayEquals(new byte[] {1, 2, 3}, m.getNnBytes("bytes"));
      Assert.assertEquals(BigInteger.valueOf(-256), m.getNnBigInteger("bigint"));
      Assert.assertArrayEquals(new String[] {"a", "b"}, m.getStringArray("strs"));
      Assert.assertEquals(List.of(1L, -2L), m.getNnLongList("longs"));
      Assert.assertEquals(List.of(3, 4), m.getNnList("ints").toIntList());
      Assert.assertEquals(Color.GREEN, m.getNnEnum("enum", Color.class));
      Assert.assertEquals(List.of(Color.BLUE, Color.RED), m.getNnEnumList("enums", Color.class));
      Assert.assertEquals(List.of("BLUE", "RED"), m.getNnStringList("sortedEnums"));
      Assert.assertEquals(List.of("y", "x"), m.getNnStringList("strList"));
      Assert.assertEquals(List.of("x", "y"), m.getNnStringList("sortedStrs"));
      Assert.assertEquals(Set.of("x", "y"), m.getNnStringSet("strList"));
      List<byte[]> bytesList = m.getNnBytesList("bytesList");
      Assert.assertArrayEquals(new byte[] {8, 7}, bytesList.get(1));
      Assert.assertEquals(Map.of("k1", "v1"), m.getStringMap("strMap"));
      Assert.assertEquals(1, m.getNnMap("sub").getNnInt("x"));
      List<JsonMap> subs = m.getNnList("subs").toMapList();
      Assert.assertEquals(1, subs.size());
      Assert.assertEquals(2, subs.get(0).getNnInt("y"));
    }
  }

  @Test
  public void testMapAccessors() throws Exception {
    JsonMap m = JsonParser.parseMap(
        "{\"Name\": \"n\", \"num\": 5, \"big\": 9999999999, \"flag\": false, \"nil\": null}",
        false);

    // null values are not stored
    Assert.assertEquals(4, m.size());
    Assert.assertFalse(m.isEmpty());
    Assert.assertTrue(new JsonMap().isEmpty());
    Assert.assertFalse(m.hasObject("nil"));

    // keys are case-insensitive for the getters, but not for hasObject
    Assert.assertEquals("n", m.getString("name"));
    Assert.assertTrue(m.hasObject("Name"));
    Assert.assertFalse(m.hasObject("name"));

    Assert.assertEquals(5, m.getInt("num", 1));
    Assert.assertEquals(1, m.getInt("missing", 1));
    Assert.assertFalse(m.getBool("flag", true));
    Assert.assertTrue(m.getBool("missing", true));
    Assert.assertNull(m.getString("missing"));
    Assert.assertNull(m.getLong("missing"));
    Assert.assertNull(m.getBool("missing"));
    Assert.assertNull(m.getMap("missing"));
    Assert.assertNull(m.getList("missing"));
    Assert.assertNull(m.getInstant("missing"));
    Assert.assertNull(m.getBytes("missing"));
    Assert.assertNull(m.getBigInteger("missing"));
    Assert.assertNull(m.getEnum("missing", Color.class));
    Assert.assertNull(m.getEnumList("missing", Color.class));
    Assert.assertNull(m.getLongList("missing"));
    Assert.assertNull(m.getStringList("missing"));
    Assert.assertNull(m.getStringArray("missing"));
    Assert.assertNull(m.getStringSet("missing"));
    Assert.assertNull(m.getBytesList("missing"));
    Assert.assertNull(m.getStringMap("missing"));

    // non-null getters
    Assert.assertThrows(CodecException.class, () -> m.getNnString("missing"));
    Assert.assertThrows(CodecException.class, () -> m.getNnObject("missing"));
    Assert.assertEquals(5L, m.getNnObject("num"));

    // wrong types
    Assert.assertThrows(CodecException.class, () -> m.getString("num"));
    Assert.assertThrows(CodecException.class, () -> m.getLong("name"));
    Assert.assertThrows(CodecException.class, () -> m.getBool("num"));
    Assert.assertThrows(CodecException.class, () -> m.getMap("num"));
    Assert.assertThrows(CodecException.class, () -> m.getList("num"));
    Assert.assertThrows(CodecException.class, () -> m.getInt("big"));
    Assert.assertThrows(CodecException.class, m::toStringMap);

    // duplicated keys
    Assert.assertThrows(RuntimeException.class, () -> new JsonMap().put("a", 1).put("a", 2));
    Assert.assertThrows(CodecException.class,
        () -> JsonParser.parseMap("{\"a\": 1, \"a\": 2}", false));

    JsonMap fromMap = new JsonMap(Map.of("a", "b"));
    Assert.assertEquals(List.of("a"), fromMap.getKeys());
    Assert.assertEquals(Map.of("a", "b"), fromMap.toStringMap());
  }

  @Test
  public void testListAccessors() throws Exception {
    JsonList list = JsonParser.parseList("[\"a\", 1, {\"x\": 1}, [2], true, null]", false);
    Assert.assertEquals(6, list.size());
    Assert.assertTrue(list.withListOrMap());
    Assert.assertEquals("a", list.getAt(0));
    Assert.assertEquals(1L, list.getAt(1));
    Assert.assertTrue(list.getAt(2) instanceof JsonMap);
    Assert.assertTrue(list.getAt(3) instanceof JsonList);
    Assert.assertEquals(Boolean.TRUE, list.getAt(4));
    Assert.assertNull(list.getAt(5));

    Assert.assertThrows(CodecException.class, list::toMapList);
    Assert.assertThrows(CodecException.class, list::toLongList);
    // "a" is a string, but neither valid Base64 nor a Color
    Assert.assertThrows(IllegalArgumentException.class, list::toBytesList);
    Assert.assertThrows(IllegalArgumentException.class, () -> list.toEnumList(Color.class));

    JsonList numbers = JsonParser.parseList("[1]", false);
    Assert.assertThrows(CodecException.class, numbers::toBytesList);
    Assert.assertThrows(CodecException.class, numbers::toStringList);
    Assert.assertThrows(CodecException.class, numbers::toStringSet);
    Assert.assertThrows(CodecException.class, () -> numbers.toEnumList(Color.class));

    JsonList ints = JsonParser.parseList("[1, 2147483648]", false);
    Assert.assertFalse(ints.withListOrMap());
    Assert.assertEquals(List.of(1L, 2147483648L), ints.toLongList());
    Assert.assertThrows(CodecException.class, ints::toIntList);

    JsonList built = new JsonList();
    built.add(Instant.parse("2026-01-02T03:04:05Z"));
    built.add(new byte[] {1});
    built.add((byte[]) null); // ignored
    built.add(3L);
    built.add(new JsonList());
    Assert.assertEquals("[\"2026-01-02T03:04:05Z\",\"AQ==\",3,[]]", JsonBuilder.toJson(built));
  }

  @Test
  public void testVariableResolver() throws Exception {
    JsonMap m = JsonParser.parseMap("{\"a\": \"${x}-1\", \"sub\": {\"b\": \"${x}\"}, "
        + "\"list\": [\"${x}\", {\"c\": \"${x}\"}], \"enums\": [\"${c}\"]}", false);
    m.setVariableResolver(new VariableResolver.MapVariableResolver(Map.of("x", "X", "c", "RED")));

    Assert.assertEquals("X-1", m.getString("a"));
    Assert.assertEquals("X", m.getNnMap("sub").getString("b"));
    Assert.assertEquals(Map.of("b", "X"), m.getStringMap("sub"));
    JsonList list = m.getNnList("list");
    Assert.assertEquals("X", list.getAt(0));
    Assert.assertEquals("X", ((JsonMap) list.getAt(1)).getString("c"));
    Assert.assertEquals(List.of(Color.RED), m.getEnumList("enums", Color.class));
    Assert.assertEquals(Set.of("RED"), m.getStringSet("enums"));
  }

  @Test
  public void testNumbers() throws Exception {
    JsonList list = JsonParser.parseList(
        "[0, -3, 1.25, -0.5, 1e2, 1E+2, 2e-1, 2.5e2, 2.5E-1, 1e0]", false);
    Assert.assertEquals(0L, list.getAt(0));
    Assert.assertEquals(-3L, list.getAt(1));
    Assert.assertEquals(1.25, (double) list.getAt(2), 1e-12);
    Assert.assertEquals(-0.5, (double) list.getAt(3), 1e-12);
    Assert.assertEquals(100.0, ((Number) list.getAt(4)).doubleValue(), 1e-12);
    Assert.assertEquals(100.0, ((Number) list.getAt(5)).doubleValue(), 1e-12);
    Assert.assertEquals(0.2, ((Number) list.getAt(6)).doubleValue(), 1e-12);
    Assert.assertEquals(250.0, ((Number) list.getAt(7)).doubleValue(), 1e-12);
    Assert.assertEquals(0.25, ((Number) list.getAt(8)).doubleValue(), 1e-12);
    Assert.assertEquals(1.0, ((Number) list.getAt(9)).doubleValue(), 1e-12);

    // the builder
    JsonList out = new JsonList();
    out.addObject(Long.MIN_VALUE);
    out.addObject(Long.MAX_VALUE);
    out.addObject(0L);
    out.addObject(-0.5);
    out.addObject(-1.5);
    out.addObject(2.0);
    out.addObject(0.5f);
    out.addObject(Double.NaN);
    out.addObject(Float.POSITIVE_INFINITY);
    Assert.assertEquals("[-9223372036854775808,9223372036854775807,0,"
        + "-0.50000000000000,-1.50000000000000,2.0,0.50000000000000,null,null]",
        JsonBuilder.toJson(out));

    // round trip of the integers
    JsonList ints = JsonParser.parseList("[-9223372036854775807, 9223372036854775807]", false);
    Assert.assertEquals("[-9223372036854775807,9223372036854775807]", JsonBuilder.toJson(ints));
  }

  @Test
  public void testStringEscapes() throws Exception {
    String text = "q\"b\\s\bf\fn\nr\rt\tc\u0001u\u00fc";
    JsonMap m = new JsonMap().put("s", text);
    String json = JsonBuilder.toJson(m);
    Assert.assertEquals(
        "{\"s\": \"q\\\"b\\\\s\\bf\\fn\\nr\\rt\\tc\\u0001u\u00fc\"}", json);
    Assert.assertEquals(text, JsonParser.parseMap(json, false).getString("s"));

    Assert.assertEquals("A\u00fc\u6c34",
        JsonParser.parseMap("{\"s\": \"\\u0041\\u00FC\\u6c34\"}", false).getString("s"));
    Assert.assertEquals("a/b\tc",
        JsonParser.parseMap("{\"s\": \"a\\/b\\tc\"}", false).getString("s"));
    // a long string: the internal buffer must grow
    String longText = "x".repeat(1000);
    Assert.assertEquals(longText,
        JsonParser.parseMap("{\"s\": \"" + longText + "\"}", false).getString("s"));
    Assert.assertEquals("", JsonParser.parseMap("{\"s\": \"\"}", false).getString("s"));
  }

  @Test
  public void testComments() throws Exception {
    // comments are recognized at the beginning of every line, including the first one.
    String json = "# comment\n  // comment\n{\n  // comment\n  \"a\": 1,\n  # comment\n  \"b\": 2\n}\n// end\n";
    JsonMap m = JsonParser.parseMap(json, true);
    Assert.assertEquals(2, m.getNnInt("b"));
    Assert.assertThrows(CodecException.class, () -> JsonParser.parseMap(json, false));

    // CRLF, and a non-Latin-1 character at the beginning of a line
    String crlf = "// comment\r\n[\r\n\"\u6c34\",\r\n\u6c34\r\n]";
    Assert.assertThrows(CodecException.class, () -> JsonParser.parseList(crlf, true));
    JsonList list = JsonParser.parseList("// comment\r\n[\r\n\"\u6c34\"\r\n]\r\n", true);
    Assert.assertEquals(List.of("\u6c34"), list.toStringList());
    // only comments
    Assert.assertThrows(CodecException.class, () -> JsonParser.parseMap("# a\n# b\n", true));
  }

  @Test
  public void testParseSources() throws Exception {
    String json = "{\"a\": [1, 2]}";
    byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
    File file = tmp.newFile("a.json");
    Files.write(file.toPath(), bytes);

    for (JsonMap m : new JsonMap[] {
        JsonParser.parseMap(bytes, false),
        JsonParser.parseMap(file.toPath(), false),
        JsonParser.parseMap(new ByteArrayInputStream(bytes), false)}) {
      Assert.assertEquals(List.of(1L, 2L), m.getLongList("a"));
    }

    String listJson = "[1, 2]";
    byte[] listBytes = listJson.getBytes(StandardCharsets.UTF_8);
    File listFile = tmp.newFile("b.json");
    Files.write(listFile.toPath(), listBytes);
    for (JsonList l : new JsonList[] {
        JsonParser.parseList(listJson, false),
        JsonParser.parseList(listBytes, false),
        JsonParser.parseList(listFile.toPath(), false),
        JsonParser.parseList(new ByteArrayInputStream(listBytes), false)}) {
      Assert.assertEquals(List.of(1L, 2L), l.toLongList());
    }
  }

  @Test
  public void testInvalidJson() {
    String[] invalidMaps = {"", "  ", "[]", "{", "{\"a\"}", "{\"a\" 1}", "{a: 1}", "{\"a\": tru}",
        "{\"a\": nul}", "{\"a\": fals}", "{\"a\": -}", "{\"a\": 1.}", "{\"a\": -.5}",
        "{\"a\": 1e}", "{\"a\": 1.5e}", "{\"a\": \"\\x\"}", "{\"a\": \"\\u12G4\"}",
        "{\"a\": \"abc", "{\"a\": @}", "{\"a\": [1 2]}"};
    for (String json : invalidMaps) {
      Assert.assertThrows(json, CodecException.class, () -> JsonParser.parseMap(json, false));
    }

    Assert.assertThrows(CodecException.class, () -> JsonParser.parseList("{}", false));
  }

  @Test
  public void testPrettyFormat() {
    JsonMap m = new JsonMap().put("a", 1).put("b", new JsonMap().put("c", "d"))
        .put("e", new JsonList()).putStrings("f", List.of("x"));
    Assert.assertEquals("{\n  \"a\": 1,\n  \"b\": {\n    \"c\": \"d\"\n  },\n  \"e\": [],\n"
        + "  \"f\": [\"x\"]\n}", JsonBuilder.toPrettyJson(m));
    Assert.assertEquals("{\n}", JsonBuilder.toPrettyJson(new JsonMap()));
    Assert.assertEquals("{\"a\":1}",
        new JsonBuilder(false, "", false).doToJson(new JsonMap().put("a", 1)));

    // long lists are wrapped
    JsonList longList = new JsonList();
    for (int i = 0; i < 50; i++) {
      longList.add("item-" + i);
    }
    String pretty = JsonBuilder.toPrettyJson(longList);
    Assert.assertTrue(pretty.contains("\n"));
    Assert.assertEquals(JsonBuilder.toJson(longList), pretty.replaceAll("\n\\s*", ""));

    // list of maps
    JsonList maps = new JsonList();
    maps.add(new JsonMap().put("a", 1));
    Assert.assertEquals("[{\n    \"a\": 1\n  }\n]", JsonBuilder.toPrettyJson(maps));
  }

}
