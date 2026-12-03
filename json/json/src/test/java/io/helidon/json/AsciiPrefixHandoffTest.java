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
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AsciiPrefixHandoffTest {
    @Test
    void preservesPrefixDecodedValueAndFollowingToken() {
        for (int length : List.of(0, 1, 7, 8, 15, 47, 63, 64, 65, 127, 128, 513)) {
            String prefix = "A".repeat(length);
            check(prefix, "\\n", "\n");
            check(prefix, "\\\"", "\"");
            check(prefix, "é水😀", "é水😀");
            check(prefix, "\\uD83D\\uDE00", "😀");
        }
    }

    private static void check(String prefix, String special, String expected) {
        String literal = "\"" + prefix + special + "tail\"";
        byte[] bytes = ("x" + literal + ",2]").getBytes(StandardCharsets.UTF_8);
        var parser = JsonParser.create(bytes, 1, bytes.length - 1);
        assertThat(parser.readString(), is(prefix + expected + "tail"));
        assertThat(parser.nextToken(), is((byte) ','));
        assertThat(parser.nextToken(), is((byte) '2'));
    }

    @Test
    void resumesAtSpecialCharactersAfterEscapedAsciiRuns() {
        for (int length : List.of(0, 1, 7, 8, 15, 63, 64, 65, 128, 513)) {
            String run = "A".repeat(length);
            String literal = "\"\\n" + run + "\\t" + run + "é水😀\",1";
            var parser = JsonParser.create(literal);
            assertThat(parser.readString(), is("\n" + run + "\t" + run + "é水😀"));
            assertThat(parser.nextToken(), is((byte) ','));
            byte[] truncated = literal.getBytes(StandardCharsets.UTF_8);
            assertThrows(JsonException.class, () -> JsonParser.create(truncated, 0, length + 3).readString());
            assertThrows(JsonException.class, () -> JsonParser.create("\"\\n" + run + "\t\"").readString());
        }
        assertThrows(JsonException.class, () -> JsonParser.create("\"\\uD800abcdefgh\"").readString());
    }

    @Test
    void rejectsMalformedInputAtOrAfterTheHandoff() {
        String prefix = "\"" + "a".repeat(72);
        for (String end : List.of("", "\n\"", "\\q\"", "\\uD800x\"", "é\\q\"")) {
            assertThrows(JsonException.class, () -> JsonParser.create(prefix + end).readString());
        }
        byte[] bytes = (prefix + "😀\"").getBytes(StandardCharsets.UTF_8);
        assertThrows(JsonException.class, () -> JsonParser.create(bytes, 0, bytes.length - 2).readString());
    }
}
