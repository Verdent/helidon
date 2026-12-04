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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class DoubleRoundingTest {
    @Test
    void consumesOnlyFractionDigitsBeforeTheNextToken() {
        String digits = "093184720165392804761052";
        for (int length = 1; length <= digits.length(); length++) {
            for (String exponent : List.of("", "e-2", "E+3")) {
                String value = "-1." + digits.substring(0, length) + exponent;
                long expected = Double.doubleToRawLongBits(Double.parseDouble(value));
                // The bytes after the comma allow a whole-word read even at the last fractional digit.
                var parser = JsonParser.create("[" + value + ",987654321]");
                parser.nextToken();
                assertThat(value, Double.doubleToRawLongBits(parser.readDouble()), is(expected));
                assertThat(parser.nextToken(), is((byte) ','));
                parser.nextToken();
                assertThat(parser.readInt(), is(987654321));

                byte[] padded = ("xx" + value + "987654321").getBytes(StandardCharsets.US_ASCII);
                var slice = JsonParser.create(padded, 2, value.length());
                assertThat(value, Double.doubleToRawLongBits(slice.readDouble()), is(expected));
                assertThat(slice.hasNext(), is(false));
            }
        }
    }

    @Test
    void rejectsMalformedFractionsAndExponentsAtBlockBoundaries() {
        for (String token : List.of("1.", "1.e2", "1.1234567.8", "1.12345678.9", "1.123456789e+")) {
            var parser = JsonParser.create("[" + token + ",987654321]");
            parser.nextToken();
            assertThrows(JsonException.class, parser::readDouble);
        }
    }

    @Test
    void retainsTheLastValidByteWhenASecondDecimalPointEndsTheFraction() {
        String digits = "1234567890123456";
        for (int length = 0; length <= digits.length(); length++) {
            String prefix = "-1." + digits.substring(0, length);
            var parser = JsonParser.create(prefix + ".0123456789");
            assertThrows(JsonException.class, parser::readDouble);
            assertThat(parser.currentByte(), is((byte) prefix.charAt(prefix.length() - 1)));
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void compactCoefficientsNearRoundingMidpoints(ParserMethod method) {
        // Include coefficients that round up to a power of two, carrying out of the significand.
        for (String token : List.of("99999999999999994e-17", "99999999999999995e-17", "100000000000000012e-17",
                                    "415383748682786195e17", "76293945312499996e-22", "544451787073501526e22",
                                    "21991612297273051e-16", "55082596671741757e-16", "9630033307075479e-16",
                                    "40999643114248161e-16", "36614097034378235e21", "44695142646173689e21",
                                    "35792856096248193e21", "19316144014667995e21")) {
            for (String sign : List.of("", "-")) {
                String value = sign + token;
                var parser = method.createParser("[" + value + ",1]");
                parser.nextToken();
                assertThat(value, Double.doubleToRawLongBits(parser.readDouble()),
                           is(Double.doubleToRawLongBits(Double.parseDouble(value))));
                assertThat(parser.nextToken(), is((byte) ','));
            }
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void matchesJdkRoundingAtBoundaries(ParserMethod method) {
        for (String token : List.of("3.6942359028455404", "9.951558494902323",
                                    "9007199254740991e-1", "9007199254740992e-1", "9007199254740993e-1",
                                    "9007199254740994e-2", "9007199254740996e2", "9007199254740993e1", "9007199254740993", "100000000000000005",
                                    "1e22", "1e23", "1e-22", "1e-23", "0e99999", "1e-99999",
                                    "2.4703282292062327e-324", "2.4703282292062328e-324", "4.9406564584124654e-324",
                                    "2.2250738585072014e-308", "1.7976931348623157e308", "1.7976931348623159e308",
                                    "1.00000000000000011102230246251565404236316680908203125")) {
            for (String sign : List.of("", "-")) {
                String value = sign + token;
                long expected = Double.doubleToRawLongBits(Double.parseDouble(value));
                assertThat(value, Double.doubleToRawLongBits(method.createParser(value).readDouble()), is(expected));
                var parser = method.createParser("[" + value + ",1]");
                parser.nextToken();
                parser.mark();
                assertThat(value, Double.doubleToRawLongBits(parser.readDouble()), is(expected));
                parser.resetToMark();
                assertThat(value, Double.doubleToRawLongBits(parser.readDouble()), is(expected));
                assertThat(parser.nextToken(), is((byte) ','));
            }
        }
    }
}
