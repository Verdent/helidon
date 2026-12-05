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

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class BigDecimalValueTest {

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void testCompactValues(ParserMethod parserMethod) {
        for (String value : new String[] {
                "0",
                "-0",
                "0.00",
                "-0.00",
                "0001.2300",
                "-0001.2300",
                "9223372036854775807",
                "-9223372036854775808",
                "922337203685477580.7",
                "-922337203685477580.8",
                "0.9981858113075882",
                "0.027526786296136474",
                "0.3782145436129769"}) {
            assertValue(parserMethod.createParser(value), value);
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void testFallbackValues(ParserMethod parserMethod) {
        for (String value : new String[] {
                "9223372036854775808",
                "-9223372036854775809",
                "123456789012345678901234567890.12345678901234567890",
                "1e10",
                "1E+10",
                "1.e2"}) {
            assertValue(parserMethod.createParser(value), value);
        }

        String quoted = "12345678901234567890.1234567890";
        assertValue(parserMethod.createParser('"' + quoted + '"'), quoted);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void testInvalidValues(ParserMethod parserMethod) {
        for (String value : new String[] {".1", "-.1", "1.", "+1", "1.2.3", "1e", "-"}) {
            assertThrows(JsonException.class, parserMethod.createParser(value)::readBigDecimal, value);
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void testContinuesAfterCompactValue(ParserMethod parserMethod) {
        JsonParser parser = parserMethod.createParser("[123.4500,true]");

        assertThat(parser.nextToken(), is((byte) '1'));
        assertThat(parser.readBigDecimal(), is(new BigDecimal("123.4500")));
        assertThat(parser.nextToken(), is((byte) ','));
        assertThat(parser.nextToken(), is((byte) 't'));
        assertThat(parser.readBoolean(), is(true));
        assertThat(parser.nextToken(), is((byte) ']'));
    }

    @Test
    void testCompactValueRespectsLogicalSlice() {
        String value = "123.4500";
        byte[] json = ('x' + value + 'x').getBytes(StandardCharsets.US_ASCII);
        JsonParser parser = JsonParser.create(json, 1, value.length());

        assertThat(parser.readBigDecimal(), is(new BigDecimal(value)));
        assertThat(parser.hasNext(), is(false));
    }

    @Test
    void quotedDecimalReadersPreserveScaleAndTheFollowingToken() {
        for (String value : new String[] {
                "0001.2300", "-1.75E-13", "123456789012345678901234.001200",
                "-1234567890123456789012345678901234567.8E-123456789", "1234567890".repeat(7) + ".1200"
        }) {
            byte[] bytes = ("x\"" + value + "\",7x").getBytes(StandardCharsets.US_ASCII);
            JsonParser parser = JsonParser.create(bytes, 1, value.length() + 4);
            assertThat(parser.readBigDecimal(), is(new BigDecimal(value)));
            assertThat(parser.currentByte(), is((byte) '"'));
            assertThat(parser.nextToken(), is((byte) ','));
            assertThat(parser.nextToken(), is((byte) '7'));

            JsonParser malformed = JsonParser.create(("\"" + value + "x\"").getBytes(StandardCharsets.US_ASCII));
            assertThrows(JsonException.class, malformed::readBigDecimal);
            assertThat(malformed.currentByte(), is((byte) 'x'));
        }
    }

    private static void assertValue(JsonParser parser, String value) {
        assertThat(value, parser.readBigDecimal(), is(new BigDecimal(value)));
        assertThat(value, parser.hasNext(), is(false));
    }
}
