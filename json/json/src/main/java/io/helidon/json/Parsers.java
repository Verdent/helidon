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

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.UUID;

import io.helidon.common.Api;

/**
 * Utility methods shared by JSON parser implementations.
 */
@Api.Internal
public final class Parsers {

    //Lookup table for converting hexadecimal characters to their numeric values
    private static final int[] HEX_DIGITS = new int[256];

    static {
        Arrays.fill(HEX_DIGITS, -1);
        for (int i = '0'; i <= '9'; ++i) {
            HEX_DIGITS[i] = (i - '0');
        }
        for (int i = 'a'; i <= 'f'; ++i) {
            HEX_DIGITS[i] = ((i - 'a') + 10);
        }
        for (int i = 'A'; i <= 'F'; ++i) {
            HEX_DIGITS[i] = ((i - 'A') + 10);
        }
    }

    private Parsers() {
    }

    /**
     * Translates a hexadecimal byte into its numeric value.
     *
     * @param b the hexadecimal byte to translate
     * @param parser the parser used to create an exception when the byte is invalid
     * @return the numeric value of the hexadecimal digit
     */
    public static int translateHex(byte b, JsonParser parser) {
        int val = HEX_DIGITS[b & 0xFF];
        if (val == -1) {
            throw parser.createException("Invalid hex digit found", b);
        }
        return val;
    }

    /**
     * Converts a byte value into a printable representation for diagnostics.
     *
     * @param c the byte value to convert
     * @return a printable representation of the byte
     */
    public static String toPrintableForm(byte c) {
        return toPrintableForm((char) c);
    }

    /**
     * Converts a character value into a printable representation for diagnostics.
     *
     * @param c the character value to convert
     * @return a printable representation of the character
     */
    public static String toPrintableForm(char c) {
        if (Character.isDigit(c) || Character.isAlphabetic(c)) {
            return "'" + c + "'";
        }
        return "0x" + hex(c);
    }

    private static String hex(char c) {
        String hexString = Integer.toHexString(c);
        if (hexString.length() == 1) {
            return "0" + hexString;
        }
        return hexString;
    }

    static int translateHex(byte b) {
        int val = HEX_DIGITS[b & 0xFF];
        if (val == -1) {
            throw new JsonDecodingException("Invalid hex digit found");
        }
        return val;
    }

    static int nextProperty(JsonParser parser, JsonStringMatcher matcher) {
        byte token = parser.nextToken();
        if (token == '}') {
            return JsonParser.END_OBJECT;
        }
        if (token != ',') {
            throw parser.createException("Expected ',' or '}'", token);
        }
        parser.nextToken();
        return parser.readProperty(matcher);
    }

    static void propertyValue(JsonParser parser) {
        byte token = parser.nextToken();
        if (token != ':') {
            throw parser.createException("Expected ':' to separate key and value", token);
        }
        parser.nextToken();
    }

    static int hexPair(byte high, byte low) {
        return (HEX_DIGITS[high & 0xff] << 4) | HEX_DIGITS[low & 0xff];
    }

    static boolean isControlCharacter(byte b) {
        return b >= 0 && b < 0x20;
    }

    static UUID tryParseUuid(byte[] buffer, int start, int end) {
        if (end - start != 36
                || buffer[start + 8] != '-'
                || buffer[start + 13] != '-'
                || buffer[start + 18] != '-'
                || buffer[start + 23] != '-') {
            return null;
        }

        int block0 = parseFourHexDigits(buffer, start);
        int block1 = parseFourHexDigits(buffer, start + 4);
        int block2 = parseFourHexDigits(buffer, start + 9);
        int block3 = parseFourHexDigits(buffer, start + 14);
        int block4 = parseFourHexDigits(buffer, start + 19);
        int block5 = parseFourHexDigits(buffer, start + 24);
        int block6 = parseFourHexDigits(buffer, start + 28);
        int block7 = parseFourHexDigits(buffer, start + 32);
        if ((block0 | block1 | block2 | block3 | block4 | block5 | block6 | block7) < 0) {
            return null;
        }

        long mostSignificant = (long) block0 << 48
                | (long) block1 << 32
                | (long) block2 << 16
                | block3;
        long leastSignificant = (long) block4 << 48
                | (long) block5 << 32
                | (long) block6 << 16
                | block7;
        return new UUID(mostSignificant, leastSignificant);
    }

    static LocalDate tryParseLocalDate(byte[] buffer, int start, int end) {
        if (end - start != 10
                || buffer[start + 4] != '-'
                || buffer[start + 7] != '-') {
            return null;
        }

        int year = parseFourDigits(buffer, start);
        int month = parseTwoDigits(buffer, start + 5);
        int day = parseTwoDigits(buffer, start + 8);
        if (year < 0 || month < 0 || day < 0) {
            return null;
        }

        try {
            return LocalDate.of(year, month, day);
        } catch (DateTimeException e) {
            return null;
        }
    }

    static OffsetDateTime tryParseOffsetDateTime(byte[] buffer, int start, int end) {
        if (end - start < 17
                || buffer[start + 4] != '-'
                || buffer[start + 7] != '-'
                || buffer[start + 10] != 'T'
                || buffer[start + 13] != ':') {
            return null;
        }

        int year = parseFourDigits(buffer, start);
        int month = parseTwoDigits(buffer, start + 5);
        int day = parseTwoDigits(buffer, start + 8);
        int hour = parseTwoDigits(buffer, start + 11);
        int minute = parseTwoDigits(buffer, start + 14);
        if (year < 0 || month < 0 || day < 0 || hour < 0 || minute < 0) {
            return null;
        }

        int index = start + 16;
        int second = 0;
        int nano = 0;
        if (index < end && buffer[index] == ':') {
            if (index + 3 > end) {
                return null;
            }
            second = parseTwoDigits(buffer, index + 1);
            if (second < 0) {
                return null;
            }
            index += 3;
            if (index < end && buffer[index] == '.') {
                index++;
                int fractionDigits = 0;
                while (index < end && fractionDigits < 9) {
                    int digit = decimalDigit(buffer[index]);
                    if (digit < 0) {
                        break;
                    }
                    nano = nano * 10 + digit;
                    fractionDigits++;
                    index++;
                }
                if (fractionDigits == 0 || (index < end && decimalDigit(buffer[index]) >= 0)) {
                    return null;
                }
                for (; fractionDigits < 9; fractionDigits++) {
                    nano *= 10;
                }
            }
        }

        if (index >= end) {
            return null;
        }
        int offsetSeconds;
        byte offsetStart = buffer[index++];
        if (offsetStart == 'Z') {
            if (index != end) {
                return null;
            }
            offsetSeconds = 0;
        } else if (offsetStart == '+' || offsetStart == '-') {
            if (end - index < 5 || buffer[index + 2] != ':') {
                return null;
            }
            int offsetHour = parseTwoDigits(buffer, index);
            int offsetMinute = parseTwoDigits(buffer, index + 3);
            if (offsetHour < 0 || offsetMinute < 0) {
                return null;
            }
            index += 5;
            int offsetSecond = 0;
            if (index < end) {
                if (end - index != 3 || buffer[index] != ':') {
                    return null;
                }
                offsetSecond = parseTwoDigits(buffer, index + 1);
                if (offsetSecond < 0) {
                    return null;
                }
                index += 3;
            }
            if (index != end) {
                return null;
            }
            if (offsetHour > 18
                    || offsetMinute > 59
                    || offsetSecond > 59
                    || (offsetHour == 18 && (offsetMinute != 0 || offsetSecond != 0))) {
                return null;
            }
            offsetSeconds = offsetHour * 3600 + offsetMinute * 60 + offsetSecond;
            if (offsetStart == '-') {
                offsetSeconds = -offsetSeconds;
            }
        } else {
            return null;
        }

        try {
            ZoneOffset offset = ZoneOffset.ofTotalSeconds(offsetSeconds);
            return OffsetDateTime.of(year, month, day, hour, minute, second, nano, offset);
        } catch (DateTimeException e) {
            return null;
        }
    }

    private static int parseFourDigits(byte[] buffer, int index) {
        int first = parseTwoDigits(buffer, index);
        int second = parseTwoDigits(buffer, index + 2);
        if (first < 0 || second < 0) {
            return -1;
        }
        return first * 100 + second;
    }

    private static int parseFourHexDigits(byte[] buffer, int index) {
        int digit0 = HEX_DIGITS[buffer[index] & 0xFF];
        int digit1 = HEX_DIGITS[buffer[index + 1] & 0xFF];
        int digit2 = HEX_DIGITS[buffer[index + 2] & 0xFF];
        int digit3 = HEX_DIGITS[buffer[index + 3] & 0xFF];
        if ((digit0 | digit1 | digit2 | digit3) < 0) {
            return -1;
        }
        return digit0 << 12 | digit1 << 8 | digit2 << 4 | digit3;
    }

    private static int parseTwoDigits(byte[] buffer, int index) {
        int first = decimalDigit(buffer[index]);
        int second = decimalDigit(buffer[index + 1]);
        if (first < 0 || second < 0) {
            return -1;
        }
        return first * 10 + second;
    }

    private static int decimalDigit(byte value) {
        int digit = value - '0';
        return digit >= 0 && digit <= 9 ? digit : -1;
    }

    static int requireUtf8Continuation(byte b, JsonParser parser) {
        int value = b & 0xFF;
        if ((value & 0xC0) != 0x80) {
            throw parser.createException("Invalid UTF-8 continuation byte", b);
        }
        return value & 0x3F;
    }

    static int decodeUtf8TwoByte(byte firstByte, byte secondByte, JsonParser parser) {
        int codePoint = ((firstByte & 0x1F) << 6)
                | requireUtf8Continuation(secondByte, parser);
        if (codePoint < 0x80) {
            throw parser.createException("Overlong UTF-8 sequence", firstByte);
        }
        return codePoint;
    }

    static int decodeUtf8ThreeByte(byte firstByte, byte secondByte, byte thirdByte, JsonParser parser) {
        int codePoint = ((firstByte & 0x0F) << 12)
                | (requireUtf8Continuation(secondByte, parser) << 6)
                | requireUtf8Continuation(thirdByte, parser);
        if (codePoint < 0x800) {
            throw parser.createException("Overlong UTF-8 sequence", firstByte);
        }
        if (Character.isSurrogate((char) codePoint)) {
            throw parser.createException("UTF-8 surrogate code points are not allowed", firstByte);
        }
        return codePoint;
    }

    static int decodeUtf8FourByte(byte firstByte, byte secondByte, byte thirdByte, byte fourthByte, JsonParser parser) {
        int codePoint = ((firstByte & 0x07) << 18)
                | (requireUtf8Continuation(secondByte, parser) << 12)
                | (requireUtf8Continuation(thirdByte, parser) << 6)
                | requireUtf8Continuation(fourthByte, parser);
        if (codePoint < 0x10000) {
            throw parser.createException("Overlong UTF-8 sequence", firstByte);
        }
        if (codePoint > 0x10FFFF) {
            throw parser.createException("Invalid UTF-8 code point", firstByte);
        }
        return codePoint;
    }

    static String decodeJsonString(byte[] buffer, int start, int length) {
        int end = start + length;
        for (int i = start; i < end; i++) {
            byte b = buffer[i];
            if (b == '\\') {
                return decodeEscapedJsonString(buffer, start, end);
            }
            if (isControlCharacter(b)) {
                throw new JsonDecodingException("Unescaped control character in JSON string");
            }
        }
        return decodeUtf8Strict(buffer, start, length);
    }

    private static String decodeEscapedJsonString(byte[] buffer, int start, int end) {
        StringBuilder builder = new StringBuilder(end - start);
        int segmentStart = start;
        boolean expectLowSurrogate = false;

        for (int i = start; i < end; i++) {
            byte current = buffer[i];
            if (current == '\\') {
                if (segmentStart < i) {
                    if (expectLowSurrogate) {
                        throw new JsonDecodingException("Low surrogate must follow the high surrogate.");
                    }
                    builder.append(decodeUtf8Strict(buffer, segmentStart, i - segmentStart));
                }
                if (++i == end) {
                    throw new JsonDecodingException("Incomplete escaped JSON string");
                }
                byte escaped = buffer[i];
                if (expectLowSurrogate && escaped != 'u') {
                    throw new JsonDecodingException("Low surrogate must follow the high surrogate.");
                }
                char decoded = switch (escaped) {
                    case '\\', '"', '/' -> (char) escaped;
                    case 'b' -> '\b';
                    case 'f' -> '\f';
                    case 'n' -> '\n';
                    case 'r' -> '\r';
                    case 't' -> '\t';
                    case 'u' -> {
                        if (i + 4 >= end) {
                            throw new JsonDecodingException("Incomplete escaped JSON string");
                        }
                        char ch = (char) (
                                (translateHex(buffer[++i]) << 12)
                                        + (translateHex(buffer[++i]) << 8)
                                        + (translateHex(buffer[++i]) << 4)
                                        + translateHex(buffer[++i]));
                        if (Character.isHighSurrogate(ch)) {
                            if (expectLowSurrogate) {
                                throw new JsonDecodingException("A high surrogate must always be followed by a low surrogate");
                            }
                            expectLowSurrogate = true;
                        } else if (Character.isLowSurrogate(ch)) {
                            if (!expectLowSurrogate) {
                                throw new JsonDecodingException("A low surrogate must always follow a high surrogate");
                            }
                            expectLowSurrogate = false;
                        } else if (expectLowSurrogate) {
                            throw new JsonDecodingException("Low surrogate must follow the high surrogate.");
                        }
                        yield ch;
                    }
                    default -> throw new JsonDecodingException("Invalid escaped value");
                };
                builder.append(decoded);
                segmentStart = i + 1;
                continue;
            }
            if (isControlCharacter(current)) {
                throw new JsonDecodingException("Unescaped control character in JSON string");
            }
        }

        if (segmentStart < end) {
            if (expectLowSurrogate) {
                throw new JsonDecodingException("Low surrogate must follow the high surrogate.");
            }
            builder.append(decodeUtf8Strict(buffer, segmentStart, end - segmentStart));
        } else if (expectLowSurrogate) {
            throw new JsonDecodingException("Low surrogate must follow the high surrogate.");
        }

        return builder.toString();
    }

    private static String decodeUtf8Strict(byte[] buffer, int start, int length) {
        try {
            return StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(buffer, start, length))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new JsonDecodingException("Invalid UTF-8 sequence in JSON string", e);
        }
    }

}
