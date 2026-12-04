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
import java.util.HexFormat;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class Utf8StringPairTest {
    @Test
    void twoByteRunsStopAtSliceAndScratchBoundaries() {
        for (int length : List.of(1, 3, 4, 7, 8, 63, 64, 65, 128)) {
            String text = "éΩЖ߿".repeat(length);
            String input = "\"" + text + "\\n" + text + "水😀\",1";
            var parser = JsonParser.create(input.getBytes(StandardCharsets.UTF_8));
            assertThat(parser.readString(), is(text + "\n" + text + "水😀"));
            assertThat(parser.nextToken(), is((byte) ','));
        }
        byte[] value = "\"αβγδ\",0".getBytes(StandardCharsets.UTF_8);
        for (int length = 1; length <= 9; length++) {
            var parser = JsonParser.create(value, 0, length);
            assertThrows(JsonException.class, parser::readString);
        }
    }

    @Test
    void validatesEveryTwoByteLane() {
        for (int lane = 0; lane < 4; lane++) {
            for (String invalid : List.of("c080", "c1bf", "ceff", "ce00", "80bf")) {
                String bytes = "22" + "ce91".repeat(lane) + invalid + "ce91".repeat(4 - lane) + "222c31";
                var parser = JsonParser.create(HexFormat.of().parseHex(bytes));
                assertThrows(JsonException.class, parser::readString);
            }
        }
    }

    @Test
    void preservesAdjacentUnitsAtScratchAndInputBoundaries() {
        for (int length : List.of(0, 1, 62, 63, 64, 127)) {
            for (String tail : List.of("水日", "日😀", "😀水", "水é", "水\u0800", "\uD7FF日", "水\uFFFD")) {
                String text = "a".repeat(length) + tail;
                byte[] input = ("x\"" + text + "\",1]xxx").getBytes(StandardCharsets.UTF_8);
                var parser = JsonParser.create(input, 1, input.length - 4);
                assertThat(parser.readString(), is(text));
                assertThat(parser.nextToken(), is((byte) ','));
            }
        }
    }

    @Test
    void longRunsResumeAtEscapesAndSupplementaryCharacters() {
        for (int length : List.of(1, 2, 31, 32, 63, 64, 65, 128)) {
            String run = "水日".repeat(length);
            String input = "\"" + run + "\\n" + run + "😀" + run + "\"";
            var parser = JsonParser.create(input.getBytes(StandardCharsets.UTF_8));
            assertThat(parser.readString(), is(run + "\n" + run + "😀" + run));
        }
    }

    @Test
    void invalidSecondCharacterStillFails() {
        for (String second : List.of("e08080", "eda080", "e6ff80", "e680ff", "e6", "80")) {
            byte[] input = HexFormat.of().parseHex("22e6b0b4" + second + "222c313233");
            assertThrows(JsonException.class, () -> JsonParser.create(input).readString());
        }
    }
}
