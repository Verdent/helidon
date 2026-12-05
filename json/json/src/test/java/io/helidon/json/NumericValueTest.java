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

import java.math.BigInteger;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.hamcrest.CoreMatchers.containsString;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Tests for ArrayJsonParser number parsing functionality.
 * Covers integers, floating point numbers, scientific notation, and edge cases.
 */
class NumericValueTest {

    // Integer parsing tests
    @Test
    void shortReadsStopAtTheLogicalLimit() {
        byte[] source = "x-327680,9".getBytes(StandardCharsets.US_ASCII);
        JsonParser fourDigits = JsonParser.create(source, 1, 5);
        assertThat(fourDigits.readShort(), is((short) -3276));
        assertThat(fourDigits.hasNext(), is(false));

        JsonParser fiveDigits = JsonParser.create(source, 1, 6);
        assertThat(fiveDigits.readShort(), is(Short.MIN_VALUE));
        assertThat(fiveDigits.hasNext(), is(false));

        JsonParser overflow = JsonParser.create(source, 1, 7);
        assertThrows(JsonException.class, overflow::readShort);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseByteZero(ParserMethod parserMethod) {
        String json = "0";
        JsonParser parser = parserMethod.createParser(json);
        byte result = parser.readByte();

        assertThat(result, is((byte) 0));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseBytePositive(ParserMethod parserMethod) {
        String json = "127";
        JsonParser parser = parserMethod.createParser(json);
        byte result = parser.readByte();

        assertThat(result, is(Byte.MAX_VALUE));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseByteNegative(ParserMethod parserMethod) {
        String json = "-128";
        JsonParser parser = parserMethod.createParser(json);
        byte result = parser.readByte();

        assertThat(result, is(Byte.MIN_VALUE));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseByteOverflow(ParserMethod parserMethod) {
        String json = "128";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readByte);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseShortZero(ParserMethod parserMethod) {
        String json = "0";
        JsonParser parser = parserMethod.createParser(json);
        short result = parser.readShort();

        assertThat(result, is((short) 0));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseShortMaxValue(ParserMethod parserMethod) {
        String json = "32767";
        JsonParser parser = parserMethod.createParser(json);
        short result = parser.readShort();

        assertThat(result, is(Short.MAX_VALUE));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseShortMinValue(ParserMethod parserMethod) {
        String json = "-32768";
        JsonParser parser = parserMethod.createParser(json);
        short result = parser.readShort();

        assertThat(result, is(Short.MIN_VALUE));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseShortOverflow(ParserMethod parserMethod) {
        String json = "32768";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readShort);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseIntZero(ParserMethod parserMethod) {
        String json = "0";
        JsonParser parser = parserMethod.createParser(json);
        int result = parser.readInt();

        assertThat(result, is(0));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseIntMaxValue(ParserMethod parserMethod) {
        String json = "2147483647";
        JsonParser parser = parserMethod.createParser(json);
        int result = parser.readInt();

        assertThat(result, is(Integer.MAX_VALUE));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseIntMinValue(ParserMethod parserMethod) {
        String json = "-2147483648";
        JsonParser parser = parserMethod.createParser(json);
        int result = parser.readInt();

        assertThat(result, is(Integer.MIN_VALUE));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseIntOverflow(ParserMethod parserMethod) {
        String json = "2147483648";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readInt);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseLongZero(ParserMethod parserMethod) {
        String json = "0";
        JsonParser parser = parserMethod.createParser(json);
        long result = parser.readLong();

        assertThat(result, is(0L));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseLongMaxValue(ParserMethod parserMethod) {
        String json = "9223372036854775807";
        JsonParser parser = parserMethod.createParser(json);
        long result = parser.readLong();

        assertThat(result, is(Long.MAX_VALUE));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseLongMinValue(ParserMethod parserMethod) {
        String json = "-9223372036854775808";
        JsonParser parser = parserMethod.createParser(json);
        long result = parser.readLong();

        assertThat(result, is(Long.MIN_VALUE));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseLongOverflow(ParserMethod parserMethod) {
        String json = "9223372036854775808";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readLong);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseLongPackedBoundariesAndState(ParserMethod parserMethod) {
        String[][] cases = {
                {"12345678,00000000000", "12345678", ","},
                {"123456789,0000000000", "123456789", ","},
                {"1234567890123456]000", "1234567890123456", "]"},
                {"12345678901234567}00", "12345678901234567", "}"},
                {"123456789012345678\"0", "123456789012345678", "\""},
                {"1234567890123456789 true", "1234567890123456789", "t"},
                {"-12345678901234567]00", "-12345678901234567", "]"},
                {"9223372036854775807,0", "9223372036854775807", ","},
                {"-9223372036854775808,0", "-9223372036854775808", ","}
        };

        for (String[] testCase : cases) {
            JsonParser parser = parserMethod.createParser(testCase[0]);
            long expected = Long.parseLong(testCase[1]);

            assertThat(parserMethod + " value for " + testCase[0], parser.readLong(), is(expected));
            assertThat(parserMethod + " cursor for " + testCase[0],
                       parser.currentByte(),
                       is((byte) testCase[1].charAt(testCase[1].length() - 1)));
            assertThat(parserMethod + " hasNext for " + testCase[0], parser.hasNext(), is(true));
            assertThat(parserMethod + " next token for " + testCase[0],
                       parser.nextToken(),
                       is((byte) testCase[2].charAt(0)));
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseLongPackedFallbackState(ParserMethod parserMethod) {
        String[][] cases = {
                {"123456789012345678.75 true0000", "5", "t"},
                {"123456789012345678e2 true00000", "8", "e"},
                {"123456789012345678:0000000000", "8", ":"},
                {"123456789012345678x0000000000", "8", "x"}
        };

        for (String[] testCase : cases) {
            JsonParser parser = parserMethod.createParser(testCase[0]);

            assertThat(parserMethod + " value for " + testCase[0],
                       parser.readLong(),
                       is(123456789012345678L));
            assertThat(parserMethod + " cursor for " + testCase[0],
                       parser.currentByte(),
                       is((byte) testCase[1].charAt(0)));
            assertThat(parserMethod + " hasNext for " + testCase[0], parser.hasNext(), is(true));
            assertThat(parserMethod + " next token for " + testCase[0],
                       parser.nextToken(),
                       is((byte) testCase[2].charAt(0)));
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseLongPackedOverflowState(ParserMethod parserMethod) {
        String[] cases = {
                "9223372036854775808,0",
                "-9223372036854775809,0",
                "10000000000000000000,0",
                "00000000000000000000,0"
        };

        for (String json : cases) {
            JsonParser parser = parserMethod.createParser(json);

            JsonException exception = assertThrows(JsonException.class, parser::readLong, parserMethod + " " + json);
            assertThat(exception.getMessage(), containsString("The number is too big for a long value"));
            assertThat(parserMethod + " cursor for " + json,
                       parser.currentByte(),
                       is((byte) json.charAt(json.indexOf(',') - 1)));
            assertThat(parserMethod + " hasNext for " + json, parser.hasNext(), is(true));
            assertThat(parserMethod + " next token for " + json, parser.nextToken(), is((byte) ','));
        }
    }

    @Test
    public void testParseLongArraySliceAlignmentsAndLogicalBounds() {
        String packedJson = "123456789012345678,0";
        byte[] packedToken = packedJson.getBytes(StandardCharsets.UTF_8);
        String boundedJson = Long.toString(Long.MAX_VALUE);
        byte[] boundedToken = boundedJson.getBytes(StandardCharsets.UTF_8);

        for (int offset = 0; offset < 16; offset++) {
            byte[] packedBuffer = new byte[offset + packedToken.length + Long.BYTES];
            Arrays.fill(packedBuffer, (byte) '9');
            System.arraycopy(packedToken, 0, packedBuffer, offset, packedToken.length);
            JsonParser packedParser = JsonParser.create(packedBuffer, offset, packedToken.length);

            assertThat("packed value at offset " + offset, packedParser.readLong(), is(123456789012345678L));
            assertThat("packed cursor at offset " + offset, packedParser.currentByte(), is((byte) '8'));
            assertThat("packed next token at offset " + offset, packedParser.nextToken(), is((byte) ','));

            byte[] boundedBuffer = new byte[offset + boundedToken.length + Long.BYTES];
            Arrays.fill(boundedBuffer, (byte) '9');
            System.arraycopy(boundedToken, 0, boundedBuffer, offset, boundedToken.length);
            JsonParser boundedParser = JsonParser.create(boundedBuffer, offset, boundedToken.length);

            assertThat("bounded value at offset " + offset, boundedParser.readLong(), is(Long.MAX_VALUE));
            assertThat("bounded cursor at offset " + offset, boundedParser.currentByte(), is((byte) '7'));
            assertThat("bounded hasNext at offset " + offset, boundedParser.hasNext(), is(false));
        }
    }

    // Floating point parsing tests
    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatZero(ParserMethod parserMethod) {
        String json = "0.0";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        assertEquals(0.0f, result, 0.0001f);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatPositive(ParserMethod parserMethod) {
        String json = "123.456";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        assertEquals(123.456f, result, 0.0001f);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatNegative(ParserMethod parserMethod) {
        String json = "-123.456";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        assertEquals(-123.456f, result, 0.0001f);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatScientificPositive(ParserMethod parserMethod) {
        String json = "1.23e10";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        assertEquals(1.23e10f, result, 1e6f); // Allow some precision loss
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatScientificNegative(ParserMethod parserMethod) {
        String json = "1.23e-10";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        assertEquals(1.23e-10f, result, 1e-14f);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatScientificUppercase(ParserMethod parserMethod) {
        String json = "1.23E5";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        assertEquals(1.23E5f, result, 0.1f);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatIntegerPartOnly(ParserMethod parserMethod) {
        String json = "42";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        assertEquals(42.0f, result, 0.0001f);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatFractionalPartOnly(ParserMethod parserMethod) {
        String json = "0.5";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        assertEquals(0.5f, result, 0.0001f);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseDoubleZero(ParserMethod parserMethod) {
        String json = "0.0";
        JsonParser parser = parserMethod.createParser(json);
        double result = parser.readDouble();

        assertEquals(0.0, result, 0.0001);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseDoublePositive(ParserMethod parserMethod) {
        String json = "123.456789";
        JsonParser parser = parserMethod.createParser(json);
        double result = parser.readDouble();

        assertEquals(123.456789, result, 0.0001);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseDoubleNegative(ParserMethod parserMethod) {
        String json = "-123.456789";
        JsonParser parser = parserMethod.createParser(json);
        double result = parser.readDouble();

        assertEquals(-123.456789, result, 0.0001);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseDoubleScientificLarge(ParserMethod parserMethod) {
        String json = "1.23e100";
        JsonParser parser = parserMethod.createParser(json);
        double result = parser.readDouble();

        assertEquals(1.23e100, result, 1e96);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseDoubleScientificSmall(ParserMethod parserMethod) {
        String json = "1.23e-100";
        JsonParser parser = parserMethod.createParser(json);
        double result = parser.readDouble();

        assertEquals(1.23e-100, result, 1e-104);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseDoubleMaxPrecision(ParserMethod parserMethod) {
        String json = "0.123456789012345678901234567890123456789";
        JsonParser parser = parserMethod.createParser(json);
        double result = parser.readDouble();

        // Double has about 15 decimal digits of precision
        assertThat(result, is(Double.parseDouble(json)));
        assertThat(parser.hasNext(), is(false));
    }

    // Edge cases and error conditions
    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseIntLeadingZeros(ParserMethod parserMethod) {
        String json = "007";
        JsonParser parser = parserMethod.createParser(json);
        int result = parser.readInt();

        assertThat(result, is(7));
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatLeadingZeros(ParserMethod parserMethod) {
        String json = "007.5";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        assertEquals(7.5f, result, 0.0001f);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatMultipleDecimalPoints(ParserMethod parserMethod) {
        String json = "1.2.3";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readFloat);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatMultipleExponents(ParserMethod parserMethod) {
        String json = "1.2e3e4";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readFloat);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatExponentWithoutNumber(ParserMethod parserMethod) {
        String json = "1.2e";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readFloat);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseIntNonNumeric(ParserMethod parserMethod) {
        String json = "abc";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readInt);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatNonNumeric(ParserMethod parserMethod) {
        String json = "abc";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readFloat);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatJustExponent(ParserMethod parserMethod) {
        String json = "e10";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readFloat);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testCreateExceptionWithCausePreservesParserContext(ParserMethod parserMethod) {
        JsonParser parser = parserMethod.createParser("123");
        NumberFormatException cause = new NumberFormatException("boom");

        JsonException exception = parser.createException("Invalid number", cause);

        assertThat(exception.getCause(), is(cause));
        assertThat(exception.getMessage().contains("Invalid number"), is(true));
        assertThat(exception.getMessage().contains("Error at JSON index"), is(true));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testReadBigIntegerPreservesNumberFormatCause(ParserMethod parserMethod) {
        JsonParser parser = parserMethod.createParser("1.0");

        JsonException exception = assertThrows(JsonException.class, parser::readBigInteger);

        assertThat(exception.getCause() instanceof NumberFormatException, is(true));
        assertThat(exception.getMessage().contains("Invalid number"), is(true));
        assertThat(exception.getMessage().contains("Error at JSON index"), is(true));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatExponentWithPlus(ParserMethod parserMethod) {
        String json = "1.23e+10";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        assertEquals(1.23e10f, result, 1e6f);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatExponentWithMinus(ParserMethod parserMethod) {
        String json = "1.23e-5";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        assertEquals(1.23e-5f, result, 1e-9f);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatLargeExponent(ParserMethod parserMethod) {
        String json = "1.0e1000";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        // Very large exponents should result in infinity
        assertEquals(Float.POSITIVE_INFINITY, result, 0.0f);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatSmallExponent(ParserMethod parserMethod) {
        String json = "1.0e-1000";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        // Very small exponents should result in zero
        assertEquals(0.0f, result, 0.0f);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseDoubleLargeExponent(ParserMethod parserMethod) {
        String json = "1.0e1000";
        JsonParser parser = parserMethod.createParser(json);
        double result = parser.readDouble();

        // Very large exponents should result in infinity
        assertEquals(Double.POSITIVE_INFINITY, result, 0.0);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseDoubleSmallExponent(ParserMethod parserMethod) {
        String json = "1.0e-1000";
        JsonParser parser = parserMethod.createParser(json);
        double result = parser.readDouble();

        // Very small exponents should result in zero
        assertEquals(0.0, result, 0.0);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseLongVeryLargeNumber(ParserMethod parserMethod) {
        String json = "999999999999999999999999999999";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readLong);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseIntVeryLargeNumber(ParserMethod parserMethod) {
        String json = "999999999999999999999999999999";
        JsonParser parser = parserMethod.createParser(json);

        assertThrows(JsonException.class, parser::readInt);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseIntFromDecimalSkipsFraction(ParserMethod parserMethod) {
        // Reading an int from a decimal number should consume the integer part (123),
        // leave the parser positioned at the last digit of the fractional part ('6'),
        // and allow parsing to continue.
        String json = "123.456 true";
        JsonParser parser = parserMethod.createParser(json);

        int result = parser.readInt();
        assertThat(result, is(123));

        // Parser should now be at '6' (last digit of the fraction) and still have data left
        assertThat(parser.currentByte(), is((byte) '6'));
        assertThat(parser.hasNext(), is(true));

        // Continue parsing to ensure the parser can proceed to the next token (should skip whitespace)
        byte nextToken = parser.nextToken();
        assertThat(nextToken, is((byte) 't'));
        assertThat(parser.readBoolean(), is(true));
        assertThat(parser.hasNext(), is(false));
    }

    // Test different number formats and representations
    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatNegativeExponent(ParserMethod parserMethod) {
        String json = "123.456E-10";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        assertEquals(123.456e-10f, result, 1e-14f);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseDoubleNegativeExponent(ParserMethod parserMethod) {
        String json = "123.456E-10";
        JsonParser parser = parserMethod.createParser(json);
        double result = parser.readDouble();

        assertEquals(123.456e-10, result, 1e-14);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseFloatUppercaseExponent(ParserMethod parserMethod) {
        String json = "1.5E5";
        JsonParser parser = parserMethod.createParser(json);
        float result = parser.readFloat();

        assertEquals(150000.0f, result, 0.1f);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    public void testParseDoubleUppercaseExponent(ParserMethod parserMethod) {
        String json = "1.5E5";
        JsonParser parser = parserMethod.createParser(json);
        double result = parser.readDouble();

        assertEquals(150000.0, result, 0.1);
        assertThat(parser.hasNext(), is(false));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void floatRoundingUsesTheOriginalDecimalAtBinaryMidpoints(ParserMethod method) {
        for (String token : Arrays.asList("1.0000000596046448", "1.0000001788139343", "-1.0000000596046448",
                                          "7.00649232162408535461864791645e-46", "3.4028235677973366163753939546e38",
                                          "11754943508222875e-54", "-11754943508222874e-54",
                                          "34028235677973367e22", "34028235677973365e22", "-0.0", "1e-9999")) {
            JsonParser parser = method.createParser("[" + token + ",2]", 6);
            parser.nextToken();
            assertThat(Float.floatToRawIntBits(parser.readFloat()), is(Float.floatToRawIntBits(Float.parseFloat(token))));
            assertThat(parser.nextToken(), is((byte) ','));
        }
    }

    @Test
    void compactFloatScalingPreservesTheExactCoefficientBoundaries() {
        for (long coefficient = (1L << 24) - 1; coefficient <= (1L << 24) + 1; coefficient++) {
            for (int exponent : Arrays.asList(-11, -10, 0, 10, 11)) {
                String token = "-" + coefficient + "e" + exponent;
                var parser = JsonParser.create("[" + token + ",2]");
                parser.nextToken();
                assertThat(Float.floatToRawIntBits(parser.readFloat()), is(Float.floatToRawIntBits(Float.parseFloat(token))));
                assertThat(parser.nextToken(), is((byte) ','));
            }
        }
    }

    @Test
    void plainFloatsRoundAtSignificandBoundaries() {
        for (String token : Arrays.asList("16777217", "33554435", "-999999999999999999",
                                          "1.0000000596046448", "1.0000001788139343", "0.00000000000000001")) {
            var parser = JsonParser.create(token);
            assertThat(Float.floatToRawIntBits(parser.readFloat()), is(Float.floatToRawIntBits(Float.parseFloat(token))));
            assertThat(parser.hasNext(), is(false));
        }
    }

    @Test
    void wideDecimalsRetainScaleAcrossTheUnsignedLongBoundary() {
        for (String token : Arrays.asList("9223372036854775808.000", "-18446744073709551616.00",
                                          "0.9999999999999999999999999999999999999e7",
                                          "99999999999999999999.999999999999999999",
                                          "999999999999999999999.999999999999999999")) {
            var parser = JsonParser.create("[" + token + ",2]");
            parser.nextToken();
            assertThat(parser.readBigDecimal(), is(new BigDecimal(token)));
            assertThat(parser.nextToken(), is((byte) ','));
        }
        for (String token : Arrays.asList("12345678901234567890.0.2", "12345678901234567890.0e+",
                                          "9999999999999999999e3e3")) {
            assertThrows(JsonException.class, () -> JsonParser.create(token).readBigDecimal());
        }
    }

    @Test
    void packedLongDigitsRespectSliceAndSeparatorBoundaries() {
        String digits = "1234567890123456789";
        for (int length = 1; length <= digits.length(); length++) {
            for (String sign : Arrays.asList("", "-")) {
                String token = sign + digits.substring(0, length);
                long expected = Long.parseLong(token);
                byte[] input = ("xx" + token + "12345678").getBytes(StandardCharsets.US_ASCII);
                var slice = JsonParser.create(input, 2, token.length());
                assertThat(slice.readLong(), is(expected));
                assertThat(slice.hasNext(), is(false));

                var parser = JsonParser.create("[" + token + ".0,12345678]");
                parser.nextToken();
                assertThat(parser.readLong(), is(expected));
                assertThat(parser.nextToken(), is((byte) ','));
            }
        }
        assertThrows(JsonException.class, () -> JsonParser.create("9223372036854775808").readLong());
        assertThrows(JsonException.class, () -> JsonParser.create("-9223372036854775809").readLong());
    }

    @Test
    void wideBigIntegerPreservesCarriesAndBoundaries() {
        for (String token : Arrays.asList("00000000000000000000000000", "9223372036854775808", "18446744073709551615",
                                          "18446744073709551616", "18446744073709551617", "9".repeat(38), "1".repeat(39))) {
            for (String sign : Arrays.asList("", "-")) {
                String value = sign + token;
                byte[] input = ("x" + value + "7").getBytes(StandardCharsets.US_ASCII);
                var parser = JsonParser.create(input, 1, value.length());
                assertThat(parser.readBigInteger(), is(new BigInteger(value)));
                assertThat(parser.hasNext(), is(false));
            }
        }
        assertThrows(JsonException.class, () -> JsonParser.create("12345678901234567.89").readBigInteger());
    }

    @Test
    void compactBigIntegerPreservesTheMagnitudeAndCursor() {
        for (String token : Arrays.asList("0", "-0", "01234567", "+12345678", "-999999999999999999",
                                          "9999999999999999999", "-123456789012345678901234567890")) {
            for (String wire : Arrays.asList(token, "\"" + token + "\"")) {
                var parser = JsonParser.create("[" + wire + ",1]");
                parser.nextToken();
                assertThat(parser.readBigInteger(), is(new BigInteger(token)));
                assertThat(parser.nextToken(), is((byte) ','));
            }
        }
        for (String invalid : Arrays.asList("1.0", "1e2", "\"-\"", "\"12x\"")) {
            assertThrows(JsonException.class, () -> JsonParser.create(invalid).readBigInteger());
        }
    }

    @Test
    void compactDecimalExponentsPreserveScaleAndFollowingToken() {
        for (String token : Arrays.asList("1.2300e+4", "-0.000e-12", "9223372036854775807E-4",
                                          "-9223372036854775808e2", "123e00000000001", "1.0e-2147483646")) {
            var parser = JsonParser.create("[" + token + ",2]");
            parser.nextToken();
            assertThat(parser.readBigDecimal(), is(new BigDecimal(token)));
            assertThat(parser.nextToken(), is((byte) ','));
        }
        for (String invalid : Arrays.asList("1e", "1.0e+", "1e2.3", "1e2e4", "1e99999999999")) {
            assertThrows(JsonException.class, () -> JsonParser.create(invalid).readBigDecimal());
        }
    }

}
