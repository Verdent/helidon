/*
 * Copyright (c) 2026 Oracle and/or its affiliates.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package io.helidon.json;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests for ArrayJsonParser string handling functionality.
 * Covers basic strings, escaped characters, Unicode, UTF-8 multibyte sequences, and edge cases.
 */
class StringValueTest {

    @Test
    public void testJsonStringValueRejectsMalformedUtf8() {
        JsonString value = JsonString.create(new byte[] {(byte) 0xC0, (byte) 0xAF});

        assertThrows(JsonException.class, value::value);
    }

    // Basic ASCII string tests
    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testBasicAsciiString(ParserMethod parserMethod) {
        String json = "\"hello world\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("hello world"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testEmptyString(ParserMethod parserMethod) {
        String json = "\"\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is(""));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testSingleCharacterString(ParserMethod parserMethod) {
        String json = "\"a\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("a"));
        assertThat(parser.hasNext(), is(false));
    }

    @Test
    void singleAsciiStringsKeepTheirValueAfterTheInputChanges() {
        for (char value = ' '; value <= 0x7f; value++) {
            if (value != '"' && value != '\\') {
                byte[] input = {'"', (byte) value, '"', ',', '7'};
                JsonParser parser = JsonParser.create(input);
                String actual = parser.readString();
                input[1] = 'x';

                assertThat(actual, is(String.valueOf(value)));
                assertThat(parser.nextToken(), is((byte) ','));
            }
        }
    }

    @Test
    void latin1SuffixPreservesTheFollowingTokenAcrossBufferGrowth() {
        for (int length : new int[] {0, 7, 63, 64, 128}) {
            String prefix = "A".repeat(length) + "é";
            String suffix = "a".repeat(length);
            String expected = prefix + suffix;
            byte[] source = ('"' + expected + "\",\"" + prefix + "\\n城\"").getBytes(StandardCharsets.UTF_8);
            JsonParser parser = JsonParser.create(source);
            assertThat(parser.readString(), is(expected));
            assertThat(parser.nextToken(), is((byte) ','));
            assertThat(parser.nextToken(), is((byte) '"'));
            assertThat(parser.readString(), is(prefix + "\n城"));
            assertThat(parser.hasNext(), is(false));
        }
    }

    @Test
    void adjacentUnicodeEscapesHandOffAtTheBufferBoundary() {
        for (int length : new int[] {0, 62, 63, 64}) {
            String prefix = "A".repeat(length);
            String escaped = prefix + "\\u57CE\\u4EAC\\uD83D\\uDE9A";
            JsonParser parser = JsonParser.create(('"' + escaped + "\\tend\",7").getBytes(StandardCharsets.US_ASCII));
            assertThat(parser.readString(), is(prefix + "城京🚚\tend"));
            assertThat(parser.nextToken(), is((byte) ','));
            assertThat(parser.nextToken(), is((byte) '7'));

            JsonParser invalid = JsonParser.create(('"' + escaped + "\\uDC00\"").getBytes(StandardCharsets.US_ASCII));
            assertThrows(JsonException.class, invalid::readString);
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testStringWithSpaces(ParserMethod parserMethod) {
        String json = "\"  hello   world  \"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("  hello   world  "));
        assertThat(parser.hasNext(), is(false));
    }

    @Test
    public void testAsciiFastPathBoundaries() {
        for (int length : new int[] {0, 1, 7, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32,
                55, 56, 57, 63, 64, 65, 100, 127, 128, 129, 256, 10_000}) {
            String expected = "a".repeat(length);
            byte[] json = ("xxx\"" + expected + "\"xxx").getBytes(StandardCharsets.UTF_8);
            JsonParser parser = JsonParser.create(json, 3, length + 2);

            assertThat("Unexpected value for length " + length, parser.readString(), is(expected));
            assertThat("Unexpected parser state for length " + length, parser.hasNext(), is(false));
        }
    }

    @Test
    public void testAsciiWordScannerStopsInEveryProbeAndLane() {
        for (int offset = 0; offset < 56; offset++) {
            String expected = "a".repeat(offset);
            JsonParser parser = JsonParser.create("[\"" + expected + "\",1234567]");

            assertThat("Unexpected opening token for offset " + offset, parser.nextToken(), is((byte) '"'));
            assertThat("Unexpected value for offset " + offset, parser.readString(), is(expected));
            assertThat("Unexpected separator for offset " + offset, parser.nextToken(), is((byte) ','));
            assertThat("Unexpected trailing value for offset " + offset, parser.nextToken(), is((byte) '1'));
        }
    }

    @Test
    public void testAsciiWordScannerFallsBackInEveryProbe() {
        for (int offset = 0; offset < 56; offset++) {
            String prefix = "a".repeat(offset);

            JsonParser escaped = JsonParser.create("[\"" + prefix + "\\nend\",1234567]");
            assertThat(escaped.nextToken(), is((byte) '"'));
            assertThat("Unexpected escaped value for offset " + offset,
                       escaped.readString(),
                       is(prefix + "\nend"));

            JsonParser utf8 = JsonParser.create("[\"" + prefix + "©end\",1234567]");
            assertThat(utf8.nextToken(), is((byte) '"'));
            assertThat("Unexpected UTF-8 value for offset " + offset,
                       utf8.readString(),
                       is(prefix + "©end"));

            byte[] controlJson = ("[\"" + prefix + "x\",1234567]").getBytes(StandardCharsets.UTF_8);
            controlJson[offset + 2] = 0x1f;
            JsonParser control = JsonParser.create(controlJson);
            assertThat(control.nextToken(), is((byte) '"'));
            assertThrows(JsonException.class, control::readString);
        }
    }

    @Test
    public void testAsciiWordScannerRejectsEveryControlByte() {
        for (int controlByte = 0; controlByte < 0x20; controlByte++) {
            byte[] json = "[\"aaaaaaaax\",1234567]".getBytes(StandardCharsets.UTF_8);
            json[9] = (byte) controlByte;
            JsonParser parser = JsonParser.create(json);

            assertThat(parser.nextToken(), is((byte) '"'));
            assertThrows(JsonException.class, parser::readString);
        }
    }

    @Test
    public void testAsciiWordScannerRespectsLogicalSliceAtProbeBoundaries() {
        for (int length : new int[] {0, 7, 8, 15, 16, 23, 24, 31, 32, 47, 48, 55, 56}) {
            byte[] json = ('x' + ('"' + "a".repeat(length) + '"')).getBytes(StandardCharsets.UTF_8);
            JsonParser parser = JsonParser.create(json, 1, length + 1);

            assertThrows(JsonException.class, parser::readString);
        }
    }

    @Test
    public void testAsciiFastPathFallsBackAtBoundaries() {
        for (int prefixLength : new int[] {0, 63, 64, 65, 100, 127, 128, 129}) {
            String prefix = "a".repeat(prefixLength);

            JsonParser escapedParser = JsonParser.create(('"' + prefix + "\\nend\"").getBytes(StandardCharsets.UTF_8));
            assertThat(escapedParser.readString(), is(prefix + "\nend"));

            JsonParser escapedQuoteParser = JsonParser.create(
                    ('"' + prefix + "\\\"end\"").getBytes(StandardCharsets.UTF_8));
            assertThat(escapedQuoteParser.readString(), is(prefix + "\"end"));

            JsonParser utf8Parser = JsonParser.create(('"' + prefix + "©end\"").getBytes(StandardCharsets.UTF_8));
            assertThat(utf8Parser.readString(), is(prefix + "©end"));
        }
    }

    @Test
    public void testAsciiFastPathRespectsLogicalSlice() {
        for (int length : new int[] {64, 128, 129}) {
            String expected = "a".repeat(length);
            byte[] validJson = ('x' + ('"' + expected + '"') + 'x').getBytes(StandardCharsets.UTF_8);
            JsonParser parser = JsonParser.create(validJson, 1, expected.length() + 2);

            assertThat(parser.readString(), is(expected));
            assertThat(parser.hasNext(), is(false));

            byte[] quoteOutsideSlice = ('x' + ('"' + expected + '"')).getBytes(StandardCharsets.UTF_8);
            JsonParser incompleteParser = JsonParser.create(quoteOutsideSlice, 1, expected.length() + 1);
            assertThrows(JsonException.class, incompleteParser::readString);
        }
    }

    @Test
    public void testAsciiFastPathReturnsDefensiveCopy() {
        String expected = "a".repeat(128);
        byte[] json = ('"' + expected + '"').getBytes(StandardCharsets.UTF_8);
        JsonParser parser = JsonParser.create(json);
        String result = parser.readString();

        json[1] = 'X';
        assertThat(result, is(expected));
    }

    @Test
    public void testAsciiFastPathPreservesControlCharacterValidation() {
        for (int offset : new int[] {0, 64, 65, 127, 128, 129}) {
            byte[] json = ('"' + "a".repeat(offset) + "x\"").getBytes(StandardCharsets.UTF_8);
            json[offset + 1] = 0x1f;
            JsonParser parser = JsonParser.create(json);

            assertThrows(JsonException.class, parser::readString);
        }
    }

    @Test
    public void testAsciiFastPathPreservesInvalidUtf8Validation() {
        for (int offset : new int[] {127, 128}) {
            byte[] invalidContinuation = ('"' + "a".repeat(offset) + "x\"").getBytes(StandardCharsets.UTF_8);
            invalidContinuation[offset + 1] = (byte) 0x80;
            assertThrows(JsonException.class, JsonParser.create(invalidContinuation)::readString);

            byte[] incompleteSequence = ('"' + "a".repeat(offset) + "xx\"").getBytes(StandardCharsets.UTF_8);
            incompleteSequence[offset + 1] = (byte) 0xE2;
            incompleteSequence[offset + 2] = (byte) 0x82;
            assertThrows(JsonException.class, JsonParser.create(incompleteSequence)::readString);
        }
    }

    @Test
    public void testAsciiFastPathPreservesTrailingTokens() {
        for (int length : new int[] {64, 65, 127, 128, 129}) {
            String expected = "a".repeat(length);
            JsonParser parser = JsonParser.create("[\"" + expected + "\",0]");

            assertThat(parser.nextToken(), is((byte) '"'));
            assertThat(parser.readString(), is(expected));
            assertThat(parser.nextToken(), is((byte) ','));
            assertThat(parser.nextToken(), is((byte) '0'));
        }
    }

    @Test
    public void testAsciiFastPathPreservesIncompleteStringValidation() {
        for (int length : new int[] {127, 128, 129}) {
            JsonParser parser = JsonParser.create('"' + "a".repeat(length));

            assertThrows(JsonException.class, parser::readString);
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadStringAsHashEscapedContent(ParserMethod parserMethod) {
        String expected = "He said \"hello\"";
        JsonParser parser = parserMethod.createParser("\"He said \\\"hello\\\"\"");

        assertThat(parser.readStringAsHash(), is(JsonParserArray.fnv1aHashUtf8(expected)));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadStringAsHashAcrossBufferBoundary(ParserMethod parserMethod) {
        String expected = "město";
        JsonParser parser = parserMethod.createParser("\"" + expected + "\"", 6);

        assertThat(parser.readStringAsHash(), is(JsonParserArray.fnv1aHashUtf8(expected)));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadStringAsHashShortAsciiKeyWithTrailingData(ParserMethod parserMethod) {
        String expected = "abcdefghijklmno";
        JsonParser parser = parserMethod.createParser("\"" + expected + "\":0}");

        assertThat(parser.readStringAsHash(), is(JsonParserArray.fnv1aHashUtf8(expected)));
        assertThat(parser.hasNext(), is(true));
        assertThat(parser.nextToken(), is((byte) ':'));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadStringAsHashUnicodeEscape(ParserMethod parserMethod) {
        String expected = "město";
        JsonParser parser = parserMethod.createParser("\"\\u006d\\u011bsto\"");

        assertThat(parser.readStringAsHash(), is(JsonParserArray.fnv1aHashUtf8(expected)));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadStringAsHashUnicodeEscapeSurrogatePair(ParserMethod parserMethod) {
        String expected = "😀🚀";
        JsonParser parser = parserMethod.createParser("\"\\uD83D\\uDE00\\uD83D\\uDE80\"");

        assertThat(parser.readStringAsHash(), is(JsonParserArray.fnv1aHashUtf8(expected)));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadStringAsHashEscapedContentAcrossStreamBoundary(ParserMethod parserMethod) {
        String expected = "He said \"hello\"";
        JsonParser parser = parserMethod.createParser("\"He said \\\"hello\\\"\"", 6);

        assertThat(parser.readStringAsHash(), is(JsonParserArray.fnv1aHashUtf8(expected)));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadStringAsHashUnicodeEscapeAcrossStreamBoundary(ParserMethod parserMethod) {
        String expected = "město";
        JsonParser parser = parserMethod.createParser("\"\\u006d\\u011bsto\"", 6);

        assertThat(parser.readStringAsHash(), is(JsonParserArray.fnv1aHashUtf8(expected)));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadStringAsHashSurrogatePairAcrossStreamBoundary(ParserMethod parserMethod) {
        String expected = "😀🚀";
        JsonParser parser = parserMethod.createParser("\"\\uD83D\\uDE00\\uD83D\\uDE80\"", 6);

        assertThat(parser.readStringAsHash(), is(JsonParserArray.fnv1aHashUtf8(expected)));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadStringAsHashUtf8CodePointAcrossStreamBoundary(ParserMethod parserMethod) {
        String expected = "😀🚀";
        JsonParser parser = parserMethod.createParser("\"" + expected + "\"", 6);

        assertThat(parser.readStringAsHash(), is(JsonParserArray.fnv1aHashUtf8(expected)));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadStringAsHashHighSurrogateWithoutLowSurrogate(ParserMethod parserMethod) {
        JsonParser parser = parserMethod.createParser("\"\\uD83DA\"");

        assertThrows(JsonException.class, parser::readStringAsHash);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadStringAsHashLowSurrogateWithoutHighSurrogate(ParserMethod parserMethod) {
        JsonParser parser = parserMethod.createParser("\"\\uDE00\"");

        assertThrows(JsonException.class, parser::readStringAsHash);
    }

    // Escaped character tests
    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testEscapedQuote(ParserMethod parserMethod) {
        String json = "\"He said \\\"hello\\\"\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("He said \"hello\""));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testEscapedBackslash(ParserMethod parserMethod) {
        String json = "\"path\\\\to\\\\file\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("path\\to\\file"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testEscapedSolidus(ParserMethod parserMethod) {
        String json = "\"http:\\/\\/example.com\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("http://example.com"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testEscapedBackspace(ParserMethod parserMethod) {
        String json = "\"line1\\bline2\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("line1\bline2"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testEscapedFormFeed(ParserMethod parserMethod) {
        String json = "\"page1\\fpage2\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("page1\fpage2"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testEscapedNewline(ParserMethod parserMethod) {
        String json = "\"line1\\nline2\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("line1\nline2"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testEscapedCarriageReturn(ParserMethod parserMethod) {
        String json = "\"line1\\rline2\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("line1\rline2"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testEscapedTab(ParserMethod parserMethod) {
        String json = "\"col1\\tcol2\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("col1\tcol2"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testMultipleEscapedCharacters(ParserMethod parserMethod) {
        String json = "\"\\n\\t\\r\\f\\b\\\\\\\"\\\"\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("\n\t\r\f\b\\\"\""));
        assertThat(parser.hasNext(), is(false));
    }

    // Unicode escape sequence tests (\\uXXXX)
    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testUnicodeEscapeBasic(ParserMethod parserMethod) {
        String json = "\"\\u0041\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("A"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testUnicodeEscapeLowercase(ParserMethod parserMethod) {
        String json = "\"\\u0061\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("a"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testUnicodeEscapeEuroSymbol(ParserMethod parserMethod) {
        String json = "\"\\u20AC\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("€"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testUnicodeEscapeMultiple(ParserMethod parserMethod) {
        String json = "\"\\u0048\\u0065\\u006C\\u006C\\u006F\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("Hello"));
        assertThat(parser.hasNext(), is(false));
    }

    // UTF-8 multibyte sequence tests
    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testUtf8TwoByteSequence(ParserMethod parserMethod) {
        // U+00A9 (copyright symbol) - 2 bytes in UTF-8: C2 A9
        String json = "\"©\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("©"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testUtf8ThreeByteSequence(ParserMethod parserMethod) {
        // U+20AC (euro symbol) - 3 bytes in UTF-8: E2 82 AC
        String json = "\"€\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("€"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testUtf8FourByteSequence(ParserMethod parserMethod) {
        // U+1F600 (grinning face emoji) - 4 bytes in UTF-8: F0 9F 98 80
        String json = "\"😀\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("😀"));
        assertThat(parser.hasNext(), is(false));
    }

    // Surrogate pair tests
    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testSurrogatePairInJson(ParserMethod parserMethod) {
        // U+1F600 (grinning face) as surrogate pair in JSON: \uD83D\uDE00
        String json = "\"\\uD83D\\uDE00\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("😀"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testMultipleSurrogatePairs(ParserMethod parserMethod) {
        // Multiple emojis with surrogate pairs
        String json = "\"\\uD83D\\uDE00\\uD83D\\uDE01\\uD83D\\uDE02\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("😀😁😂"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testMixedAsciiAndSurrogates(ParserMethod parserMethod) {
        String json = "\"Hello \\uD83D\\uDE00 World\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("Hello 😀 World"));
        assertThat(parser.hasNext(), is(false));
    }

    @Test
    void reportsTheFirstInvalidUnicodeEscapeDigit() {
        for (int i = 0; i < 4; i++) {
            String digits = "0Aa9";
            String invalid = digits.substring(0, i) + "g" + digits.substring(i + 1);
            var parser = JsonParser.create("\"\\u" + invalid + "\"");
            assertThrows(JsonException.class, parser::readString);
            assertThat(parser.currentByte(), is((byte) 'g'));
        }
    }

    @Test
    void rawStringScanHonorsEscapesAndTheLogicalEnd() {
        String wire = "\"abcdefghijk\\\"continued\"";
        byte[] source = ("p" + wire + ",2").getBytes(StandardCharsets.US_ASCII);
        var parser = JsonParser.create(source, 1, source.length - 1);
        assertThat(parser.readJsonString().value(), is("abcdefghijk\"continued"));
        assertThat(parser.nextToken(), is((byte) ','));
        var truncated = JsonParser.create(source, 1, wire.length() - 1);
        assertThrows(JsonException.class, truncated::readJsonString);
    }

    @Test
    void longRawStringsPreserveEscapedQuotesAcrossWordBoundaries() {
        for (int length = 126; length <= 146; length++) {
            for (int slashes = 0; slashes < 7; slashes++) {
                String prefix = "a".repeat(length);
                String ending = (slashes & 1) == 0 ? "" : "tail\"";
                String wire = "\"" + prefix + "\\".repeat(slashes) + "\"" + ending + ",2]";
                String expected = prefix + "\\".repeat(slashes / 2) + ((slashes & 1) == 0 ? "" : "\"tail");
                var parser = JsonParser.create(wire);
                assertThat(parser.readJsonString().value(), is(expected));
                assertThat(parser.nextToken(), is((byte) ','));
            }
        }
    }

    // Error case tests
    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testInvalidUnicodeEscape(ParserMethod parserMethod) {
        // Invalid hex digit 'G'
        String json = "\"\\u004G\"";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readString);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testIncompleteUnicodeEscape(ParserMethod parserMethod) {
        String json = "\"\\u004\"";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readString);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testInvalidUtf8Sequence(ParserMethod parserMethod) {
        // Invalid UTF-8: isolated continuation byte - create directly with bytes
        byte[] invalidUtf8 = new byte[] {'"', (byte) 0x80, '"'};
        JsonParserArray parser = new JsonParserArray(invalidUtf8);

        assertThrows(JsonException.class, parser::readString);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadStringAsHashInvalidUtf8Sequence(ParserMethod parserMethod) {
        byte[] invalidUtf8 = new byte[] {'"', (byte) 0x80, '"'};
        JsonParserArray parser = new JsonParserArray(invalidUtf8);

        assertThrows(JsonException.class, parser::readStringAsHash);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testIncompleteUtf8Sequence(ParserMethod parserMethod) {
        // Incomplete 3-byte sequence: E2 82 (missing AC) - create directly with bytes
        byte[] incompleteUtf8 = new byte[] {'"', (byte) 0xE2, (byte) 0x82, '"'};
        JsonParserArray parser = new JsonParserArray(incompleteUtf8);

        assertThrows(JsonException.class, parser::readString);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadStringAsHashIncompleteUtf8Sequence(ParserMethod parserMethod) {
        byte[] incompleteUtf8 = new byte[] {'"', (byte) 0xE2, (byte) 0x82, '"'};
        JsonParserArray parser = new JsonParserArray(incompleteUtf8);

        assertThrows(JsonException.class, parser::readStringAsHash);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testUnterminatedString(ParserMethod parserMethod) {
        String json = "\"hello";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readString);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testInvalidEscapeSequence(ParserMethod parserMethod) {
        String json = "\"\\z\"";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readString);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testHighSurrogateWithoutLowSurrogate(ParserMethod parserMethod) {
        // High surrogate followed by regular character instead of low surrogate
        String json = "\"\\uD83DA\"";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readString);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testLowSurrogateWithoutHighSurrogate(ParserMethod parserMethod) {
        // Low surrogate without preceding high surrogate
        String json = "\"\\uDE00\"";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readString);
    }

    // Edge case tests
    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testStringWithNullCharacter(ParserMethod parserMethod) {
        String json = "\"hello\\u0000world\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("hello\u0000world"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testStringWithControlCharacters(ParserMethod parserMethod) {
        String json = "\"\\u0001\\u0002\\u001F\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("\u0001\u0002\u001F"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testVeryLongString(ParserMethod parserMethod) {
        int count = 10000;
        String expected = "a".repeat(count);
        String json = "\"" + expected + "\"";

        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result.length(), is(count));
        assertThat(result, is(expected));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testStringWithEscapedQuotesAtBoundaries(ParserMethod parserMethod) {
        String json = "\"\\\"hello\\\"world\\\"\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("\"hello\"world\""));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testComplexMixedString(ParserMethod parserMethod) {
        // Mix of ASCII, escaped chars, Unicode escapes, and UTF-8 multibyte chars
        String json = "\"Hello\\n\\u0041\\u4E2D\\u6587©\\uD83D\\uDE00\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("Hello\nA中文©😀"));
        assertThat(parser.hasNext(), is(false));
    }

    // Test readChar method specifically (uses decodeUtf8ToChar)
    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadCharAscii(ParserMethod parserMethod) {
        String json = "\"A\"";
        JsonParser parser = parserMethod.createParser(json);
        char result = parser.readChar();

        assertEquals('A', result);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadCharUnicodeEscape(ParserMethod parserMethod) {
        String json = "\"\\u0042\"";
        JsonParser parser = parserMethod.createParser(json);
        char result = parser.readChar();

        assertEquals('B', result);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadCharUtf8TwoByte(ParserMethod parserMethod) {
        String json = "\"©\"";
        JsonParser parser = parserMethod.createParser(json);
        char result = parser.readChar();

        assertEquals('©', result);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadCharUtf8ThreeByte(ParserMethod parserMethod) {
        String json = "\"€\"";
        JsonParser parser = parserMethod.createParser(json);
        char result = parser.readChar();

        assertEquals('€', result);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadCharRejectsSurrogate(ParserMethod parserMethod) {
        // This should fail because surrogate pairs require 2 chars
        String json = "\"\\uD83D\\uDE00\"";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readChar);
    }

    // Additional corner cases
    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testStringWithAllWhitespace(ParserMethod parserMethod) {
        String json = "\"\\n\\t\\r \"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("\n\t\r "));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testStringWithOnlyEscapedCharacters(ParserMethod parserMethod) {
        String json = "\"\\n\\t\\r\\f\\b\\\\\\\"\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("\n\t\r\f\b\\\""));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testStringWithEscapedNull(ParserMethod parserMethod) {
        String json = "\"\\u0000\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("\u0000"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testStringWithMaximumUnicodeCodePoint(ParserMethod parserMethod) {
        // U+10FFFF - maximum valid Unicode code point
        String json = "\"\\uDBFF\\uDFFF\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("\uDBFF\uDFFF"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testStringWithMixedSurrogatesAndRegular(ParserMethod parserMethod) {
        // Mix of surrogate pairs and regular characters
        String json = "\"A\\uD83D\\uDE00B\\uD83D\\uDE01C\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("A😀B😁C"));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testStringWithConsecutiveEscapedSequences(ParserMethod parserMethod) {
        String json = "\"\\\\\\n\\\\\\t\\\\\\\"\"";
        JsonParser parser = parserMethod.createParser(json);
        String result = parser.readString();

        assertThat(result, is("\\\n\\\t\\\""));
        assertThat(parser.hasNext(), is(false));
    }

}
