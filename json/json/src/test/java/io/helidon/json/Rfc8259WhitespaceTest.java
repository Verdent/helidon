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

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.hamcrest.CoreMatchers.containsString;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.startsWith;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * RFC 8259 whitespace grammar and token-scanning tests.
 */
class Rfc8259WhitespaceTest {

    private static final byte[] JSON_WHITESPACE = {' ', '\t', '\n', '\r'};

    /**
     * RFC 8259 section 2 defines JSON whitespace as exactly space, horizontal tab,
     * line feed, and carriage return.
     * Spec: https://www.rfc-editor.org/rfc/rfc8259#section-2
     */
    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void testSkipsEachJsonWhitespaceByte(ParserMethod parserMethod) {
        for (byte whitespace : JSON_WHITESPACE) {
            JsonParser parser = createParser(parserMethod, new byte[] {'x', whitespace, 'y'}, 6);

            assertThat(parserMethod + " whitespace 0x" + Integer.toHexString(whitespace),
                       parser.nextToken(),
                       is((byte) 'y'));
            assertThat(parser.currentByte(), is((byte) 'y'));
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void testSkipsLongMixedWhitespaceRunsAcrossStreamBuffers(ParserMethod parserMethod) {
        byte[] json = new byte[66];
        json[0] = 'x';
        for (int i = 1; i < json.length - 1; i++) {
            json[i] = JSON_WHITESPACE[(i - 1) % JSON_WHITESPACE.length];
        }
        json[json.length - 1] = 'y';

        JsonParser parser = createParser(parserMethod, json, 6);

        assertThat(parser.nextToken(), is((byte) 'y'));
        assertThat(parser.currentByte(), is((byte) 'y'));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void testSkipsWhitespaceAtJsonStructuralBoundaries(ParserMethod parserMethod) {
        String json = " \t\n\r{ \t\"value\"\n:\r[ true\t,\nfalse\r, null , -1 , \"x\" ] }";
        JsonParser parser = parserMethod.createParser(json, 6);

        JsonObject object = parser.readJsonObject();

        JsonArray values = object.arrayValue("value").orElseThrow();
        assertThat(values.size(), is(5));
        assertThat(values.get(0, JsonNull.instance()).asBoolean().value(), is(true));
        assertThat(values.get(1, JsonNull.instance()).asBoolean().value(), is(false));
        assertThat(values.get(2, JsonBoolean.FALSE), is(JsonNull.instance()));
        assertThat(values.get(3, JsonNull.instance()).asNumber().intValue(), is(-1));
        assertThat(values.get(4, JsonNull.instance()).asString().value(), is("x"));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void testCompactTokensAreReturnedWithoutModification(ParserMethod parserMethod) {
        byte[] expected = "{}[],:\"-0123456789tfn".getBytes(StandardCharsets.US_ASCII);
        byte[] json = new byte[expected.length + 1];
        json[0] = 'x';
        System.arraycopy(expected, 0, json, 1, expected.length);
        JsonParser parser = createParser(parserMethod, json, 6);

        for (byte token : expected) {
            assertThat(parser.nextToken(), is(token));
            assertThat(parser.currentByte(), is(token));
        }
    }

    /**
     * Bytes at or below space that are not one of the four RFC 8259 whitespace
     * bytes remain visible to the grammar and must not be silently skipped.
     */
    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void testDoesNotSkipOtherControlBytes(ParserMethod parserMethod) {
        for (int value = 0; value <= 0x20; value++) {
            byte control = (byte) value;
            if (control == ' ' || control == '\t' || control == '\n' || control == '\r') {
                continue;
            }
            JsonParser parser = createParser(parserMethod, new byte[] {'x', control, 'y'}, 6);

            assertThat(parserMethod + " control 0x" + Integer.toHexString(value),
                       parser.nextToken(),
                       is(control));
            assertThat(parser.currentByte(), is(control));
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void testHighBitBytesRemainVisibleToTokenScanner(ParserMethod parserMethod) {
        for (int value = 0x80; value <= 0xFF; value++) {
            byte highBitByte = (byte) value;
            JsonParser parser = createParser(parserMethod, new byte[] {'x', highBitByte, 'y'}, 6);

            assertThat(parserMethod + " byte 0x" + Integer.toHexString(value),
                       parser.nextToken(),
                       is(highBitByte));
            assertThat(parser.currentByte(), is(highBitByte));
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void testWhitespaceAtEndReportsExactParserSpecificFailure(ParserMethod parserMethod) {
        for (int runLength = 1; runLength <= 8; runLength++) {
            for (byte terminalWhitespace : JSON_WHITESPACE) {
                byte[] json = new byte[runLength + 1];
                json[0] = 'x';
                for (int i = 1; i < json.length; i++) {
                    json[i] = JSON_WHITESPACE[(i - 1) % JSON_WHITESPACE.length];
                }
                json[json.length - 1] = terminalWhitespace;
                JsonParser parser = createParser(parserMethod, json, 6);

                JsonException exception = assertThrows(JsonException.class, parser::nextToken);

                if (parserMethod == ParserMethod.ARRAY) {
                    assertThat(exception.getMessage(),
                               startsWith("Unexpected end of the JSON found\nError at JSON index: 2\n"));
                    if (runLength > 1) {
                        assertThat(parser.currentByte(), is(json[2]));
                    }
                } else {
                    assertThat(exception.getMessage(),
                               startsWith("Incomplete JSON data\nError at JSON index: 0\n"));
                    assertThat(parser.currentByte(), is(terminalWhitespace));
                }
            }
        }
    }

    @Test
    void testArraySlicesSkipWhitespaceAtEveryAlignment() {
        byte[] logicalJson = {' ', '[', ' ', '\t', '\n', '\r', ']'};
        for (int alignment = 0; alignment < 16; alignment++) {
            byte[] padded = new byte[alignment + logicalJson.length + 16];
            Arrays.fill(padded, (byte) '!');
            System.arraycopy(logicalJson, 0, padded, alignment, logicalJson.length);

            JsonParser parser = JsonParser.create(padded, alignment, logicalJson.length);

            assertThat("alignment " + alignment, parser.currentByte(), is((byte) '['));
            assertThat("alignment " + alignment, parser.nextToken(), is((byte) ']'));
            assertThat("alignment " + alignment, parser.currentByte(), is((byte) ']'));
        }
    }

    @Test
    void testArraySlicesDoNotScanBeyondLogicalEndAtEveryAlignment() {
        byte[] logicalJson = {'[', ' ', '\t', '\n', '\r'};
        for (int alignment = 0; alignment < 16; alignment++) {
            byte[] padded = new byte[alignment + logicalJson.length + 16];
            Arrays.fill(padded, (byte) ']');
            System.arraycopy(logicalJson, 0, padded, alignment, logicalJson.length);
            JsonParser parser = JsonParser.create(padded, alignment, logicalJson.length);

            JsonException exception = assertThrows(JsonException.class, parser::nextToken);

            assertThat(exception.getMessage(), startsWith("Unexpected end of the JSON found\n"));
            assertThat(exception.getMessage(), containsString("Error at JSON index: " + (alignment + 2) + "\n"));
            assertThat(parser.currentByte(), is((byte) '\t'));
        }
    }

    private static JsonParser createParser(ParserMethod parserMethod, byte[] json, int bufferSize) {
        return switch (parserMethod) {
            case ARRAY -> JsonParser.create(json);
            case STREAM -> JsonParser.create(new ByteArrayInputStream(json), bufferSize);
        };
    }
}
