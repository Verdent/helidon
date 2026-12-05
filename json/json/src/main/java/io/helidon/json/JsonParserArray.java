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

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.Period;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import java.util.UUID;

import io.helidon.common.buffers.BufferData;
import io.helidon.common.buffers.Bytes;

class JsonParserArray extends JsonTextParser {

    private static final VarHandle LONG_LE = MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.LITTLE_ENDIAN);

    private static final long ASCII_ZEROES = 0x3030303030303030L;
    private static final long ASCII_NINES = 0x3939393939393939L;
    private static final long EIGHT_DIGITS = 100_000_000L;
    private static final int[] POWERS_OF_TEN = {1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000};
    private static final long BYTE_ONES = 0x0101010101010101L;
    private static final long BYTE_TWOS = 0x0202020202020202L;
    private static final long BYTE_HIGH_BITS = 0x8080808080808080L;
    private static final long QUOTE_BYTES = 0x2222222222222222L;
    private static final long BACKSLASH_BYTES = 0x5c5c5c5c5c5c5c5cL;
    private static final long QUOTE_CONTROL_LIMIT_BYTES = 0x2121212121212121L;

    static final int FNV_OFFSET_BASIS = 0x811c9dc5;
    static final int FNV_PRIME = 0x01000193;

    //We need this to check if the next number digit overflows int max capacity
    static final byte BYTE_SIZE_BORDER = Byte.MAX_VALUE / 10;
    static final short SHORT_SIZE_BORDER = Short.MAX_VALUE / 10;
    static final int INT_SIZE_BORDER = Integer.MAX_VALUE / 10;
    static final long LONG_SIZE_BORDER = Long.MAX_VALUE / 10;

    //Lookup table used for transformation of a number character in a byte form to its int equivalent
    static final int[] WHOLE_NUMBER_PARTS = new int[256];
    //Contains true for any number related char
    static final boolean[] VALID_NUMBER_PARTS = new boolean[256];
    //Lookup table for whitespace detection
    static final boolean[] WHITESPACE_CHARS = new boolean[256];

    /**
     * Cached POW10 for double fast path calculations.
     */
    static final double[] POW10_DOUBLE_CACHE = {
            1.0, 10.0, 100.0, 1000.0, 10000.0, 100000.0, 1000000.0, 10000000.0,
            100000000.0, 1000000000.0, 10000000000.0, 100000000000.0,
            1000000000000.0, 10000000000000.0, 100000000000000.0,
            1000000000000000.0, 10000000000000000.0, 100000000000000000.0,
            1000000000000000000.0, 10000000000000000000.0, 1.0e20, 1.0e21, 1.0e22
    };
    static final int POW10_DOUBLE_CACHE_SIZE = POW10_DOUBLE_CACHE.length;
    static final int DOT_MARK = -2;

    private static final DateTimeFactory<Instant> INSTANT =
            (date, time, offset, _) -> Instant.ofEpochSecond(date.toEpochSecond(time, offset), time.getNano());
    private static final DateTimeFactory<LocalDateTime> LOCAL_DATE_TIME = (date, time, _, _) -> LocalDateTime.of(date, time);
    private static final DateTimeFactory<OffsetDateTime> OFFSET_DATE_TIME =
            (date, time, offset, _) -> OffsetDateTime.of(date, time, offset);
    private static final DateTimeFactory<ZonedDateTime> ZONED_DATE_TIME =
            (date, time, offset, zone) -> ZonedDateTime.ofInstant(LocalDateTime.of(date, time), offset, zone);

    static {
        Arrays.fill(WHOLE_NUMBER_PARTS, -1);
        for (int i = '0'; i <= '9'; ++i) {
            WHOLE_NUMBER_PARTS[i] = i - '0';
        }
        //Marker for number resolving
        //if dot has been found and we wanted just the decimal part, we need to skip the rest of the number
        WHOLE_NUMBER_PARTS[Bytes.DOT_BYTE] = DOT_MARK;

        //'e', 'E', '.', '-', '+', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9'
        for (int i = '0'; i <= '9'; ++i) {
            VALID_NUMBER_PARTS[i] = true;
        }
        VALID_NUMBER_PARTS['-'] = true;
        VALID_NUMBER_PARTS['+'] = true;
        VALID_NUMBER_PARTS['.'] = true;
        VALID_NUMBER_PARTS['e'] = true;
        VALID_NUMBER_PARTS['E'] = true;

        // ASCII whitespace
        WHITESPACE_CHARS[0x09] = true; // TAB
        WHITESPACE_CHARS[0x0A] = true; // LF
        WHITESPACE_CHARS[0x0D] = true; // CR
        WHITESPACE_CHARS[0x20] = true; // SPACE
    }

    private int stringBufferLength = 64;
    private char[] stringBuffer;

    private final byte[] buffer;
    private int currentIndex = 0;
    private final int bufferLength;

    private int mark = -1;
    private boolean replayMarked = false;

    JsonParserArray(byte[] buffer) {
        this.buffer = buffer;
        this.bufferLength = buffer.length;
    }

    JsonParserArray(byte[] buffer, int start, int length) {
        this.buffer = buffer;
        this.currentIndex = start;
        this.bufferLength = start + length;
    }

    @Override
    public byte currentByte() {
        return buffer[currentIndex];
    }

    @Override
    public byte nextToken() {
        if (++currentIndex == bufferLength) {
            throw createException("Unexpected end of the JSON found");
        }
        byte b = buffer[currentIndex];
        if ((b & 0xFF) > 0x20) {
            return b;
        }
        return nextTokenSlow(b);
    }

    private byte nextTokenSlow(byte b) {
        if (!WHITESPACE_CHARS[b & 0xFF]) {
            return b;
        }
        if (++currentIndex == bufferLength) {
            throw createException("Unexpected end of the JSON found");
        }
        b = buffer[currentIndex];
        if (!WHITESPACE_CHARS[b & 0xFF]) {
            return b;
        }
        //We dont know how many spaces, new lines etc is there present, lets start looping
        for (int i = currentIndex + 1; i < bufferLength; i++) {
            b = buffer[i];
            if (!WHITESPACE_CHARS[b & 0xFF]) {
                currentIndex = i;
                return b;
            }
        }
        throw createException("Unexpected end of the JSON found");
    }

    @Override
    public int readString(JsonStringMatcher matcher) {
        if (matcher instanceof AsciiStringMatcher ascii && buffer[currentIndex] == '"') {
            int start = currentIndex + 1;
            long hit = ascii.recognize(buffer, start, bufferLength);
            if (hit >= 0) {
                currentIndex = start + (int) (hit >>> Integer.SIZE);
                return (int) hit;
            }
            matcher = ascii.decoded();
        }
        return readString(matcher, buffer, currentIndex, bufferLength);
    }

    @Override
    public boolean tryReadProperty(JsonKey key) {
        int value = Objects.requireNonNull(key).firstPropertyValue(buffer, currentIndex, bufferLength);
        if (value < 0) {
            return false;
        }
        currentIndex = value;
        return true;
    }

    @Override
    public boolean tryNextProperty(JsonKey key) {
        int value = Objects.requireNonNull(key).nextPropertyValue(buffer, currentIndex + 1, bufferLength);
        if (value < 0) {
            return false;
        }
        currentIndex = value;
        return true;
    }

    @Override
    public int readProperty(JsonStringMatcher matcher) {
        return readProperty(matcher, buffer, currentIndex, bufferLength);
    }

    @Override
    public int nextProperty(JsonStringMatcher matcher) {
        return nextProperty(matcher, buffer, currentIndex, bufferLength);
    }

    @Override
    void stringPosition(int position) {
        currentIndex = position;
    }

    @Override
    byte nextStringEvent() {
        int position = nextStringEvent(buffer, currentIndex + 1, bufferLength);
        if (position == bufferLength) {
            throw createException("Unexpected end of string. Incomplete JSON or incorrect use of the skip method");
        }
        currentIndex = position;
        return buffer[position];
    }

    @Override
    int readUtf8CodePoint(byte currentByte) {
        int value = currentByte & 0xFF;
        if ((value & 0xE0) == 0xC0) {
            ensure(1);
            return Parsers.decodeUtf8TwoByte(currentByte, readNextByte(), this);
        }
        if ((value & 0xF0) == 0xE0) {
            ensure(2);
            byte second = buffer[++currentIndex];
            byte third = buffer[++currentIndex];
            return Parsers.decodeUtf8ThreeByte(currentByte, second, third, this);
        }
        if ((value & 0xF8) == 0xF0) {
            ensure(3);
            byte second = buffer[++currentIndex];
            byte third = buffer[++currentIndex];
            byte fourth = buffer[++currentIndex];
            return Parsers.decodeUtf8FourByte(currentByte, second, third, fourth, this);
        }
        throw createException("Invalid UTF-8 byte", currentByte);
    }

    @Override
    public boolean hasNext() {
        return currentIndex + 1 < bufferLength;
    }

    @Override
    byte readNextByte() {
        return buffer[++currentIndex];
    }

    @Override
    public JsonString readJsonString() {
        int start = currentIndex + 1;
        skipString();
        int length = currentIndex - start;
        return JsonString.create(buffer, start, length);
    }

    @Override
    public JsonNumber readJsonNumber() {
        int start = currentIndex;
        skipNumber();
        return JsonNumber.create(buffer, start, currentIndex - start + 1, bigIntegerExpansionBudget());
    }

    @Override
    @SuppressWarnings("checkstyle:MethodLength") // explicit word probes keep the token reader behind one compilation boundary
    public String readString() {
        if (checkNull()) {
            return null;
        } else if (currentByte() != '"') {
            throw createException("Expected start of string", currentByte());
        }
        int stringStart = currentIndex + 1;
        int offset = stringStart;
        int wordEnd = bufferLength - Long.BYTES;
        byte[] bytes = buffer;
        if (offset <= wordEnd) {
            long stopMask = stringStopMask((long) LONG_LE.get(bytes, offset));
            if (stopMask != 0) {
                return readStringWordStop(stringStart, offset, stopMask);
            }
            offset += Long.BYTES;
            if (offset <= wordEnd) {
                stopMask = stringStopMask((long) LONG_LE.get(bytes, offset));
                if (stopMask != 0) {
                    return readStringWordStop(stringStart, offset, stopMask);
                }
                offset += Long.BYTES;
                if (offset <= wordEnd) {
                    stopMask = stringStopMask((long) LONG_LE.get(bytes, offset));
                    if (stopMask != 0) {
                        return readStringWordStop(stringStart, offset, stopMask);
                    }
                    offset += Long.BYTES;
                    if (offset <= wordEnd) {
                        stopMask = stringStopMask((long) LONG_LE.get(bytes, offset));
                        if (stopMask != 0) {
                            return readStringWordStop(stringStart, offset, stopMask);
                        }
                        offset += Long.BYTES;
                        if (offset <= wordEnd) {
                            stopMask = stringStopMask((long) LONG_LE.get(bytes, offset));
                            if (stopMask != 0) {
                                return readStringWordStop(stringStart, offset, stopMask);
                            }
                            offset += Long.BYTES;
                            if (offset <= wordEnd) {
                                stopMask = stringStopMask((long) LONG_LE.get(bytes, offset));
                                if (stopMask != 0) {
                                    return readStringWordStop(stringStart, offset, stopMask);
                                }
                                offset += Long.BYTES;
                                if (offset <= wordEnd) {
                                    stopMask = stringStopMask((long) LONG_LE.get(bytes, offset));
                                    if (stopMask != 0) {
                                        return readStringWordStop(stringStart, offset, stopMask);
                                    }
                                    offset += Long.BYTES;
                                }
                            }
                        }
                    }
                }
            }
        }
        return readStringLongTail(bytes, stringStart, offset, wordEnd);
    }

    private String readStringWordStop(int stringStart, int offset, long stopMask) {
        int stop = offset + (Long.numberOfTrailingZeros(stopMask) >>> 3);
        if (buffer[stop] == '"') {
            currentIndex = stop;
            return plainAsciiString(buffer, stringStart, stop - stringStart);
        }
        return readStringDecoded(stringStart, stop);
    }

    private String readStringLongTail(byte[] bytes, int stringStart, int offset, int wordEnd) {
        while (offset <= wordEnd) {
            long stopMask = stringStopMask((long) LONG_LE.get(bytes, offset));
            if (stopMask != 0) {
                return readStringWordStop(stringStart, offset, stopMask);
            }
            offset += Long.BYTES;
        }
        while (offset < bufferLength) {
            byte b = buffer[offset];
            if (b == '"') {
                currentIndex = offset;
                return plainAsciiString(buffer, stringStart, offset - stringStart);
            }
            if (b == '\\' || b < 0x20) {
                return readStringDecoded(stringStart, offset);
            }
            offset++;
        }
        currentIndex = offset;
        throw createException("End of the string expected. Incomplete JSON");
    }

    private String readStringDecoded(int stringStart, int stop) {
        int stringBuffIndex = stop - stringStart;
        if (stringBuffIndex >= stringBufferLength) {
            // Reserve room for the first decoded character using the usual geometric growth.
            stringBufferLength = (int) Math.min(Integer.MAX_VALUE, Long.highestOneBit(stringBuffIndex) * 2);
            stringBuffer = new char[stringBufferLength];
        } else {
            ensureStringBuffer();
        }
        // The scanner already established that this prefix is plain, valid ASCII.
        for (int i = 0; i < stringBuffIndex; i++) {
            stringBuffer[i] = (char) buffer[stringStart + i];
        }

        expectLowSurrogate(false);
        for (currentIndex = stop; currentIndex < bufferLength; currentIndex++) {
            byte b = buffer[currentIndex];
            if (b == '\\') {
                stringBuffer[stringBuffIndex++] = processEscapedSequence();
                if (!expectsLowSurrogate() && currentIndex + 1 < bufferLength) {
                    if (buffer[currentIndex + 1] != '\\') {
                        stringBuffIndex = copyPlainStringSuffix(stringBuffIndex);
                    } else {
                        stringBuffIndex = copyEscapedUnits(stringBuffIndex);
                    }
                }
            } else if (expectsLowSurrogate()) {
                throw createException("Low surrogate must follow the high surrogate.", b);
            } else if (b == '"') {
                return new String(stringBuffer, 0, stringBuffIndex);
            } else if (b >= 0) {
                if (b < 0x20) {
                    throw createException("Unescaped control character not allowed in string", b);
                }
                stringBuffer[stringBuffIndex++] = (char) b;
            } else if ((b & 0xf0) == 0xe0) {
                stringBuffIndex = decodeUtf8Run(stringBuffIndex, b);
            } else if ((b & 0xe0) == 0xc0) {
                if (b >= (byte) 0xc4) {
                    stringBuffIndex = decodeTwoByteRun(stringBuffIndex, b);
                } else {
                    ensure(1);
                    stringBuffer[stringBuffIndex++] = (char) Parsers.decodeUtf8TwoByte(b, readNextByte(), this);
                    stringBuffIndex = copyPlainStringSuffix(stringBuffIndex);
                    // The suffix scanner leaves the cursor just before its stopping byte.
                    if (currentIndex + 1 < bufferLength && buffer[currentIndex + 1] == '"') {
                        currentIndex++;
                        return new String(stringBuffer, 0, stringBuffIndex);
                    }
                }
            } else {
                // Decode UTF-8 multibyte sequence starting with this byte
                stringBuffIndex = decodeUtf8(stringBuffIndex, b);
            }
            if (stringBuffIndex == stringBufferLength) {
                increaseStringBuffer();
            }
        }
        throw createException("End of the string expected. Incomplete JSON");
    }

    private int copyEscapedUnits(int position) {
        while (position < stringBufferLength && bufferLength - currentIndex > 6
                && buffer[currentIndex + 1] == '\\' && buffer[currentIndex + 2] == 'u') {
            int unit = escapedCodeUnit(buffer, currentIndex + 3);
            // Leave malformed escapes and surrogate pairs at their opening backslash for the full decoder.
            if (unit < 0 || Character.isSurrogate((char) unit)) {
                break;
            }
            stringBuffer[position++] = (char) unit;
            currentIndex += 6;
        }
        return position;
    }

    private int copyPlainStringSuffix(int position) {
        int start = currentIndex + 1;
        int stop = nextPlainStringEvent(buffer, start, bufferLength);
        int length = stop - start;
        if (length > stringBufferLength - position) {
            int doubled = (int) Math.min(Integer.MAX_VALUE, 2L * stringBufferLength);
            increaseStringBuffer(Math.max(doubled, position + length));
        }
        for (int i = 0; i < length; i++) {
            stringBuffer[position + i] = (char) buffer[start + i];
        }
        currentIndex = stop - 1;
        return position + length;
    }

    private int decodeTwoByteRun(int position, byte first) {
        int index = currentIndex;
        while (bufferLength - index >= Long.BYTES && stringBufferLength - position >= 4) {
            long bytes = word(buffer, index);
            long invalid = (bytes & 0xc0e0c0e0c0e0c0e0L) ^ 0x80c080c080c080c0L;
            long leads = bytes & 0x001e001e001e001eL;
            invalid |= (leads - 0x0001000100010001L) & 0x8000800080008000L;
            int count = Long.numberOfTrailingZeros(invalid) / Short.SIZE;
            if (count == 0) {
                break;
            }
            long units = ((bytes & 0x001f001f001f001fL) << 6) | ((bytes >>> Byte.SIZE) & 0x003f003f003f003fL);
            // The four stores are bounded; only the validated leading units contribute to the output.
            stringBuffer[position] = (char) units;
            stringBuffer[position + 1] = (char) (units >>> 16);
            stringBuffer[position + 2] = (char) (units >>> 32);
            stringBuffer[position + 3] = (char) (units >>> 48);
            position += count;
            index += count * 2;
            if (count < 4) {
                byte next = buffer[index];
                if (next < 0x20 || next == '"' || next == '\\') {
                    break;
                }
                // A short group leaves room for one ordinary ASCII character before the next word.
                stringBuffer[position++] = (char) next;
                index++;
            }
        }
        if (index == currentIndex) {
            return decodeUtf8(position, first);
        }
        currentIndex = index - 1;
        return position;
    }

    private int decodeUtf8Run(int position, byte first) {
        int index = currentIndex;
        int lastWord = bufferLength - Long.BYTES;
        int lastPair = stringBufferLength - 2;
        while (index <= lastWord && position <= lastPair) {
            long pair = threeBytePair(word(buffer, index));
            if (pair < 0) {
                break;
            }
            stringBuffer[position++] = (char) pair;
            stringBuffer[position++] = (char) (pair >>> 24);
            index += 6;
        }
        if (index == currentIndex) {
            return decodeUtf8(position, first);
        }
        // The enclosing string loop advances past the last consumed byte.
        currentIndex = index - 1;
        return position;
    }

    private static long stringStopMask(long word) {
        long quoteOrControl = (word ^ BYTE_TWOS) - QUOTE_CONTROL_LIMIT_BYTES;
        long backslash = (word ^ BACKSLASH_BYTES) - BYTE_ONES;
        return (quoteOrControl | backslash | word) & BYTE_HIGH_BITS;
    }

    @SuppressWarnings("deprecation")
    private static String plainAsciiString(byte[] bytes, int offset, int length) {
        if (length <= 1) {
            return length == 0 ? "" : SingleAscii.VALUES[bytes[offset]];
        }
        // The scanner verified ASCII. A zero high byte copies it without charset dispatch.
        return new String(bytes, 0, offset, length);
    }

    @Override
    public UUID readUuid() {
        int start = currentIndex + 1;
        if (currentByte() == '"' && bufferLength - start > 36 && buffer[start + 36] == '"') {
            UUID result = Parsers.tryParseUuid(buffer, start, start + 36);
            if (result != null) {
                currentIndex = start + 36;
                return result;
            }
        }
        String value = readString();
        if (value == null) {
            throw createException("UUID cannot be null");
        }
        return UUID.fromString(value);
    }

    @Override
    public LocalDate readLocalDate() {
        int start = currentIndex + 1;
        if (currentByte() == '"' && bufferLength - start > 10 && buffer[start + 10] == '"') {
            LocalDate result = Parsers.tryParseLocalDate(buffer, start, start + 10);
            if (result != null) {
                currentIndex = start + 10;
                return result;
            }
        }
        String value = readString();
        if (value == null) {
            throw createException("Local date cannot be null");
        }
        return LocalDate.parse(value);
    }

    @Override
    public Duration readDuration() {
        if (currentByte() == '"') {
            Duration result = tryReadDuration(currentIndex + 1);
            if (result != null) {
                return result;
            }
        }
        return super.readDuration();
    }

    @Override
    public Period readPeriod() {
        if (currentByte() == '"') {
            Period result = tryReadPeriod(currentIndex + 1);
            if (result != null) {
                return result;
            }
        }
        return super.readPeriod();
    }

    @Override
    public LocalTime readLocalTime() {
        if (currentByte() == '"') {
            LocalTime result = tryReadLocalTime(currentIndex + 1);
            if (result != null) {
                return result;
            }
        }
        return super.readLocalTime();
    }

    @Override
    public LocalDateTime readLocalDateTime() {
        if (currentByte() == '"') {
            LocalDateTime result = tryReadDateTime(currentIndex + 1, LOCAL_DATE_TIME);
            if (result != null) {
                return result;
            }
        }
        return super.readLocalDateTime();
    }

    @Override
    public Instant readInstant() {
        int start = currentIndex + 1;
        // ISO_INSTANT requires seconds. Leave other spellings and exceptional dates to its formatter.
        if (buffer[currentIndex] == '"' && bufferLength - start >= 21 && buffer[start + 16] == ':') {
            Instant parsed = tryReadDateTime(start, INSTANT);
            if (parsed != null) {
                return parsed;
            }
        }
        return InstantReader.read(this);
    }

    @Override
    public OffsetDateTime readOffsetDateTime() {
        if (currentByte() == '"') {
            OffsetDateTime result = tryReadDateTime(currentIndex + 1, OFFSET_DATE_TIME);
            if (result != null) {
                return result;
            }
        }
        return readOffsetDateTimeFallback();
    }

    @Override
    public ZonedDateTime readZonedDateTime() {
        if (currentByte() == '"') {
            ZonedDateTime result = tryReadDateTime(currentIndex + 1, ZONED_DATE_TIME);
            if (result != null) {
                return result;
            }
        }
        return super.readZonedDateTime();
    }

    private Duration tryReadDuration(int start) {
        byte[] bytes = buffer;
        int limit = bufferLength;
        if (limit - start < 5 || bytes[start] != 'P' || bytes[start + 1] != 'T') {
            return null;
        }
        long seconds = 0;
        int previousScale = Integer.MAX_VALUE;
        int index = start + 2;
        while (index < limit) {
            int digits = index;
            int amount = 0;
            while (index < limit) {
                int digit = Parsers.decimalDigit(bytes[index]);
                if (digit < 0) {
                    break;
                }
                // Nine digits per component keep both the int value and the accumulated long seconds in range.
                if (index - digits == 9) {
                    return null;
                }
                amount = amount * 10 + digit;
                index++;
            }
            if (index == digits || index == limit) {
                return null;
            }
            int nano = 0;
            if (bytes[index] == '.') {
                long fraction = fractionalSecond(index + 1);
                if (fraction < 0) {
                    return null;
                }
                index = (int) (fraction >>> Integer.SIZE);
                if (bytes[index] != 'S') {
                    return null;
                }
                nano = (int) fraction;
            }
            int scale = switch (bytes[index++]) {
            case 'H' -> 3600;
            case 'M' -> 60;
            case 'S' -> 1;
            default -> 0;
            };
            // Components occur at most once, in descending order of scale.
            if (scale == 0 || scale >= previousScale) {
                return null;
            }
            seconds += (long) amount * scale;
            if (index < limit && bytes[index] == '"') {
                currentIndex = index;
                return Duration.ofSeconds(seconds, nano);
            }
            if (scale == 1) {
                return null;
            }
            previousScale = scale;
        }
        return null;
    }

    private Period tryReadPeriod(int start) {
        byte[] bytes = buffer;
        int limit = bufferLength;
        if (limit - start < 4 || bytes[start] != 'P') {
            return null;
        }
        long days = 0;
        int years = 0;
        int months = 0;
        int previous = 0;
        int index = start + 1;
        while (index < limit) {
            int firstDigit = index;
            int amount = 0;
            while (index < limit) {
                int digit = bytes[index] - '0';
                if (digit < 0 || digit > 9) {
                    break;
                }
                // Larger ISO components are handled by the JDK, including its overflow diagnostics.
                if (index - firstDigit == 9) {
                    return null;
                }
                amount = 10 * amount + digit;
                index++;
            }
            if (index == firstDigit || index == limit) {
                return null;
            }
            int component;
            switch (bytes[index++]) {
            case 'Y' -> {
                years = amount;
                component = 1;
            }
            case 'M' -> {
                months = amount;
                component = 2;
            }
            case 'W' -> {
                days = 7L * amount;
                component = 3;
            }
            case 'D' -> {
                days += amount;
                component = 4;
            }
            default -> {
                return null;
            }
            }
            if (component <= previous) {
                return null;
            }
            if (index < limit && bytes[index] == '"') {
                if (days > Integer.MAX_VALUE) {
                    return null;
                }
                currentIndex = index;
                return Period.of(years, months, (int) days);
            }
            previous = component;
        }
        return null;
    }

    private LocalTime tryReadLocalTime(int start) {
        byte[] bytes = buffer;
        int available = bufferLength - start;
        if (available < 6 || bytes[start + 2] != ':') {
            return null;
        }
        int end = start + 5;
        if (bytes[end] == '"') {
            int hour = Parsers.parseTwoDigits(bytes, start);
            int minute = Parsers.parseTwoDigits(bytes, start + 3);
            if ((hour | minute) < 0 || hour > 23 || minute > 59) {
                return null;
            }
            currentIndex = end;
            return LocalTime.of(hour, minute);
        }
        if (available < 9 || bytes[end] != ':') {
            return null;
        }
        long clock = packedClock(bytes, start);
        if (clock < 0) {
            return null;
        }
        int hour = (int) (clock & 0xFF);
        int minute = (int) ((clock >>> 16) & 0xFF);
        int second = (int) (clock >>> 32);
        if (hour > 23 || minute > 59 || second > 59) {
            return null;
        }
        end = start + 8;
        int nano = 0;
        if (bytes[end] == '.') {
            long fraction = fractionalSecond(end + 1);
            if (fraction < 0) {
                return null;
            }
            end = (int) (fraction >>> Integer.SIZE);
            nano = (int) fraction;
        }
        if (bytes[end] != '"') {
            return null;
        }
        currentIndex = end;
        return LocalTime.of(hour, minute, second, nano);
    }

    private <T> T tryReadDateTime(int start, DateTimeFactory<T> factory) {
        byte[] bytes = buffer;
        if (bufferLength - start < 17
                || bytes[start + 4] != '-'
                || bytes[start + 7] != '-'
                || bytes[start + 10] != 'T'
                || bytes[start + 13] != ':') {
            return null;
        }
        return tryReadDateTimeTail(start, start + 16, factory);
    }

    private <T> T tryReadDateTimeTail(int start, int index, DateTimeFactory<T> factory) {
        byte[] bytes = buffer;
        int length = bufferLength;
        long clock;
        if (bytes[index] == ':') {
            if (index + 3 >= length) {
                return null;
            }
            clock = packedClock(bytes, start + 11);
            if (clock < 0) {
                return null;
            }
            index += 3;
            if (bytes[index] == '.') {
                long fraction = fractionalSecond(index + 1);
                if (fraction < 0) {
                    return null;
                }
                return finishDateTime(start, (int) (fraction >>> Integer.SIZE), clock, (int) fraction, factory);
            }
        } else {
            int hour = Parsers.parseTwoDigits(bytes, start + 11);
            int minute = Parsers.parseTwoDigits(bytes, start + 14);
            if ((hour | minute) < 0) {
                return null;
            }
            clock = hour | ((long) minute << 16);
        }

        return finishDateTime(start, index, clock, 0, factory);
    }

    // On success the high word is the first non-digit index and the low word is the nanosecond value.
    private long fractionalSecond(int index) {
        byte[] bytes = buffer;
        int length = bufferLength;
        int nano = 0;
        int fractionDigits = 0;
        if (length - index >= Long.BYTES) {
            long chunk = word(bytes, index);
            long digits = chunk - ASCII_ZEROES;
            fractionDigits = Long.numberOfTrailingZeros(nonDigitMask(chunk, digits)) / Byte.SIZE;
            if (fractionDigits == 0) {
                return -1;
            }
            // Shift the valid prefix into the low decimal places of an eight-digit integer.
            long padded = digits << ((Long.BYTES - fractionDigits) * Byte.SIZE);
            nano = combineEightDigits(padded);
            index += fractionDigits;
        }
        while (index < length && fractionDigits < 9) {
            int digit = Parsers.decimalDigit(bytes[index]);
            if (digit < 0) {
                break;
            }
            nano = nano * 10 + digit;
            fractionDigits++;
            index++;
        }
        if (fractionDigits == 0
                || index == length
                || Parsers.decimalDigit(bytes[index]) >= 0) {
            return -1;
        }
        nano = Parsers.fractionNanos(nano, fractionDigits);
        return ((long) index << Integer.SIZE) | nano;
    }

    private <T> T finishDateTime(int start, int index, long clock, int nano, DateTimeFactory<T> factory) {
        if (factory == LOCAL_DATE_TIME) {
            // A local time must end at the closing quote, which tryCreateDateTime checks before consuming it.
            return tryCreateDateTime(start, index, clock, nano, null, factory);
        }
        if (buffer[index] == 'Z') {
            return tryCreateDateTime(start, index + 1, clock, nano, ZoneOffset.UTC, factory);
        }
        return tryReadDateTimeOffset(start, index, clock, nano, factory);
    }

    private <T> T tryReadDateTimeOffset(int start, int index, long clock, int nano, DateTimeFactory<T> factory) {
        byte[] bytes = buffer;
        int length = bufferLength;
        byte offsetStart = bytes[index++];
        if ((offsetStart != '+' && offsetStart != '-')
                || length - index < 6
                || bytes[index + 2] != ':') {
            return null;
        }
        // The preceding sign and the byte following HH:mm are both inside the logical input.
        long raw = word(bytes, index - 2);
        // Gather the two hour digits and two minute digits around the verified colon.
        int compact = ((int) (raw >>> 16) & 0xFFFF) | ((int) (raw >>> 24) & 0xFFFF0000);
        int digits = compact - (int) ASCII_ZEROES;
        if (((digits | ((int) ASCII_NINES - compact)) & 0x80808080) != 0) {
            return null;
        }
        int pairs = (digits * 10 + (digits >>> Byte.SIZE)) & 0x00FF00FF;
        int offsetHour = pairs & 0xFF;
        int offsetMinute = pairs >>> 16;
        index += 5;
        int offsetSecond = 0;
        if (bytes[index] == ':') {
            if (length - index < 4) {
                return null;
            }
            offsetSecond = Parsers.parseTwoDigits(bytes, index + 1);
            if (offsetSecond < 0) {
                return null;
            }
            index += 3;
        }
        if (offsetHour > 18
                || offsetMinute > 59
                || offsetSecond > 59
                || (offsetHour == 18 && (offsetMinute != 0 || offsetSecond != 0))) {
            return null;
        }
        int offsetSeconds = offsetHour * 3600 + offsetMinute * 60 + offsetSecond;
        if (offsetStart == '-') {
            offsetSeconds = -offsetSeconds;
        }
        return tryCreateDateTime(start,
                                 index,
                                 clock,
                                 nano,
                                 ZoneOffset.ofTotalSeconds(offsetSeconds),
                                 factory);
    }

    private <T> T tryCreateDateTime(int start, int end, long clock, int nano,
                                    ZoneOffset offset, DateTimeFactory<T> factory) {
        if (end >= bufferLength) {
            return null;
        }
        byte[] bytes = buffer;
        int regionStart = -1;
        int regionHash = 0;
        if (bytes[end] != '"') {
            if (factory != ZONED_DATE_TIME || bytes[end] != '[') {
                return null;
            }
            regionStart = end + 1;
            long region = zoneEndAndHash(regionStart);
            if (region < 0) {
                return null;
            }
            end = (int) (region >>> Integer.SIZE);
            regionHash = (int) region;
        }
        long calendar = packedDatePairs(bytes, start);
        if (calendar < 0) {
            return null;
        }
        try {
            int year = (int) (calendar & 0xFF) * 100 + (int) ((calendar >>> 16) & 0xFF);
            int month = (int) ((calendar >>> 32) & 0xFF);
            int day = (int) (calendar >>> 48);
            LocalDate date = LocalDate.of(year, month, day);
            int hour = (int) (clock & 0xFF);
            int minute = (int) ((clock >>> 16) & 0xFF);
            int second = (int) (clock >>> 32);
            LocalTime time = LocalTime.of(hour, minute, second, nano);
            ZoneId zone = offset;
            if (regionStart >= 0) {
                zone = ZoneIdLookup.resolve(bytes, regionStart, end - 1 - regionStart, regionHash);
                if (zone == null) {
                    return null;
                }
            }
            T result = factory.create(date, time, offset, zone);
            currentIndex = end;
            return result;
        } catch (DateTimeException e) {
            return null;
        }
    }

    // Pack the closing quote index above the region's String hash. A negative result selects the formatter.
    private long zoneEndAndHash(int start) {
        if (start >= bufferLength || !isAsciiLetter(buffer[start])) {
            return -1;
        }
        int hash = buffer[start];
        for (int i = start + 1; i < bufferLength; i++) {
            byte b = buffer[i];
            if (b == ']') {
                return i + 1 < bufferLength && buffer[i + 1] == '"'
                        ? ((long) (i + 1) << Integer.SIZE) | Integer.toUnsignedLong(hash)
                        : -1;
            }
            if (b < 0x20 || b == '"' || b == '\\') {
                return -1;
            }
            hash = 31 * hash + b;
        }
        return -1;
    }

    private static boolean isAsciiLetter(byte value) {
        return (value >= 'A' && value <= 'Z') || (value >= 'a' && value <= 'z');
    }

    private static long packedClock(byte[] bytes, int start) {
        // The colons in HH:mm:ss are already verified. Pack the three digit pairs followed by two ASCII zeroes.
        long clock = word(bytes, start);
        long compact = (clock & 0xFFFFL) | ((clock >>> Byte.SIZE) & 0xFFFF0000L)
                | ((clock >>> 16) & 0x0000FFFF00000000L) | 0x3030000000000000L;
        long digits = compact - ASCII_ZEROES;
        if (nonDigitMask(compact, digits) != 0) {
            return -1;
        }
        return combineDigitPairs(digits);
    }

    private static long packedDatePairs(byte[] bytes, int start) {
        // The separators in yyyy-MM-dd are already verified. Gather the eight calendar digits in order.
        long first = word(bytes, start);
        long last = word(bytes, start + 2);
        long compact = (first & 0xFFFFFFFFL)
                | ((first >>> Byte.SIZE) & 0x0000FFFF00000000L)
                | (last & 0xFFFF000000000000L);
        long digits = compact - ASCII_ZEROES;
        return nonDigitMask(compact, digits) == 0 ? combineDigitPairs(digits) : -1;
    }

    private OffsetDateTime readOffsetDateTimeFallback() {
        String value = readString();
        if (value == null) {
            throw createException("Offset date-time cannot be null");
        }
        return OffsetDateTime.parse(value);
    }

    @Override
    public char readChar() {
        if (currentByte() != '\"') {
            throw createException("Start of a string expected", currentByte());
        }
        ensure(1);
        byte b = this.buffer[++currentIndex];
        char c;
        if (b == '\\') {
            c = processEscapedSequence();
        } else if (b >= 0) {
            if (b < 0x20) {
                throw createException("Unescaped control character not allowed in string", b);
            }
            c = (char) b;
        } else {
            c = decodeUtf8ToChar(b);
        }
        if (expectsLowSurrogate()) {
            throw createException("Low surrogate must follow the high surrogate.");
        }
        if (nextToken() != '\"') {
            throw createException("End of a string expected", currentByte());
        }
        return c;
    }

    @Override
    public boolean readBoolean() {
        byte b = currentByte();
        if (b == 't') {
            ensure(3);
            if (buffer[++currentIndex] == 'r'
                    && buffer[++currentIndex] == 'u'
                    && buffer[++currentIndex] == 'e') {
                return true;
            }
            throw createException("Expected value true");
        } else if (b == 'f') {
            ensure(4);
            if (buffer[++currentIndex] == 'a'
                    && buffer[++currentIndex] == 'l'
                    && buffer[++currentIndex] == 's'
                    && buffer[++currentIndex] == 'e') {
                return false;
            }
            throw createException("Expected value false");
        }
        throw createException("Expected boolean value", b);
    }

    @Override
    public byte readByte() {
        if (currentByte() == '-') {
            currentIndex = currentIndex + 1;
            return (byte) -parseByte(true);
        } else {
            return parseByte(false);
        }
    }

    @Override
    public short readShort() {
        if (currentByte() == '-') {
            currentIndex = currentIndex + 1;
            return (short) -parseShort(true);
        } else {
            return parseShort(false);
        }
    }

    @Override
    public int readInt() {
        if (currentByte() == '-') {
            currentIndex++;
            return -parseInt(true);
        } else {
            return parseInt(false);
        }
    }

    @Override
    public long readLong() {
        if (currentByte() == '-') {
            currentIndex++;
            return -parseLong(true);
        } else {
            return parseLong(false);
        }
    }

    @Override
    public float readFloat() {
        return PlainFloat.read(this);
    }

    @Override
    public double readDouble() {
        int start = currentIndex;
        if (buffer[start] == '"') {
            return readQuotedSpecialDouble();
        }
        int first = buffer[start] == '-' ? start + 1 : start;
        if (first == bufferLength) {
            throw createException("Missing digits after sign");
        }
        int digit = buffer[first] - '0';
        if (digit < 0 || digit > 9) {
            return readUnquotedSpecialDouble(start, first);
        }
        long coefficient = digit;
        int i = first + 1;
        int block = bufferLength - i >= Long.BYTES ? parseEightDigits(i) : -1;
        if (block >= 0) {
            coefficient = coefficient * EIGHT_DIGITS + block;
            i += Long.BYTES;
            while (bufferLength - i >= Long.BYTES) {
                long chunk = (long) LONG_LE.get(buffer, i);
                long digitsInWord = chunk - ASCII_ZEROES;
                long stop = nonDigitMask(chunk, digitsInWord);
                if (stop != 0) {
                    int count = Long.numberOfTrailingZeros(stop) / Byte.SIZE;
                    if (count != 0) {
                        long padded = digitsInWord << ((Long.BYTES - count) * Byte.SIZE);
                        coefficient = coefficient * POWERS_OF_TEN[count] + combineEightDigits(padded);
                        i += count;
                    }
                    break;
                }
                coefficient = coefficient * EIGHT_DIGITS + combineEightDigits(digitsInWord);
                i += Long.BYTES;
            }
        }
        while (i < bufferLength && (digit = buffer[i] - '0') >= 0 && digit <= 9) {
            coefficient = coefficient * 10 + digit;
            i++;
        }
        int digits = i - first;
        int fractionDigits = 0;
        if (i < bufferLength && buffer[i] == '.') {
            int fractionStart = ++i;
            while (true) {
                if (bufferLength - i < Long.BYTES) {
                    while (i < bufferLength && (digit = buffer[i] - '0') >= 0 && digit <= 9) {
                        coefficient = coefficient * 10 + digit;
                        i++;
                    }
                    break;
                }
                long chunk = (long) LONG_LE.get(buffer, i);
                long digitsInWord = chunk - ASCII_ZEROES;
                long stop = nonDigitMask(chunk, digitsInWord);
                if (stop != 0) {
                    int count = Long.numberOfTrailingZeros(stop) / Byte.SIZE;
                    if (count != 0) {
                        // Discard the delimiter and later bytes, leaving leading zero digits in the low lanes.
                        long padded = digitsInWord << ((Long.BYTES - count) * Byte.SIZE);
                        coefficient = coefficient * POWERS_OF_TEN[count] + combineEightDigits(padded);
                        i += count;
                    }
                    break;
                }
                coefficient = coefficient * EIGHT_DIGITS + combineEightDigits(digitsInWord);
                i += Long.BYTES;
            }
            fractionDigits = i - fractionStart;
            if (fractionDigits == 0) {
                currentIndex = i - 1;
                throw createException("Expected a digit after the decimal point");
            }
            digits += fractionDigits;
        }
        // Up to 18 digits fit in a signed long. For longer inputs only the original bytes are used.
        if (digits > 18) {
            coefficient = -1;
        }
        if (i < bufferLength && (buffer[i] == 'e' || buffer[i] == 'E')) {
            return readDoubleExponent(start, i + 1, coefficient, fractionDigits);
        }
        return finishDouble(start, i, coefficient, -fractionDigits);
    }

    private double readDoubleExponent(int start, int i, long coefficient, int fractionDigits) {
        boolean negative = i < bufferLength && buffer[i] == '-';
        if (negative || (i < bufferLength && buffer[i] == '+')) {
            i++;
        }
        int firstDigit = i;
        int exponent = 0;
        int digit;
        while (i < bufferLength && (digit = buffer[i] - '0') >= 0 && digit <= 9) {
            // A bounded coefficient has at most 18 fractional digits; larger coefficients already use the JDK.
            if (exponent <= 1000) {
                exponent = exponent * 10 + digit;
            }
            i++;
        }
        if (i == firstDigit) {
            currentIndex = i - 1;
            throw createException("Expected a digit in the exponent");
        }
        long scale = (negative ? -exponent : exponent) - (long) fractionDigits;
        return finishDouble(start, i, coefficient, scale);
    }

    private double finishDouble(int start, int end, long coefficient, long exponent) {
        currentIndex = end - 1;
        if (end < bufferLength && VALID_NUMBER_PARTS[buffer[end] & 0xff]) {
            throw createException("Unexpected character in double", buffer[end]);
        }
        boolean negative = buffer[start] == '-';
        if (coefficient == 0) {
            return negative ? -0.0 : 0.0;
        }
        if (coefficient < 0 || exponent <= -POW10_DOUBLE_CACHE_SIZE || exponent >= POW10_DOUBLE_CACHE_SIZE) {
            return Double.parseDouble(new String(buffer, start, end - start, StandardCharsets.US_ASCII));
        }
        if (wouldRoundBeforeScaling(coefficient, (int) exponent)) {
            return DecimalScaling.toDouble(coefficient, (int) exponent, negative, buffer, start, end);
        }
        double value = coefficient;
        if (exponent < 0) {
            value /= POW10_DOUBLE_CACHE[(int) -exponent];
        } else if (exponent > 0) {
            value *= POW10_DOUBLE_CACHE[(int) exponent];
        }
        return negative ? -value : value;
    }

    private double readUnquotedSpecialDouble(int start, int first) {
        if (bufferLength - first >= 3 && buffer[first] == 'N' && buffer[first + 1] == 'a' && buffer[first + 2] == 'N') {
            currentIndex = first + 2;
            return Double.NaN;
        }
        if (bufferLength - first >= 8 && matchesInfinity(first)) {
            currentIndex = first + 7;
            return first == start ? Double.POSITIVE_INFINITY : Double.NEGATIVE_INFINITY;
        }
        throw createException("Invalid double number");
    }

    private double readQuotedSpecialDouble() {
        ensure(4);
        int valueIndex = currentIndex + 1;
        byte b = buffer[valueIndex];
        if (b == 'N') {
            if (buffer[valueIndex + 1] == 'a'
                    && buffer[valueIndex + 2] == 'N'
                    && buffer[valueIndex + 3] == '"') {
                currentIndex = valueIndex + 3;
                return Double.NaN;
            }
            throw createException("Invalid double number");
        }
        if (b == '-') {
            ensure(10);
            if (matchesInfinity(valueIndex + 1) && buffer[valueIndex + 9] == '"') {
                currentIndex = valueIndex + 9;
                return Double.NEGATIVE_INFINITY;
            }
            throw createException("Invalid double number");
        }
        ensure(9);
        if (matchesInfinity(valueIndex) && buffer[valueIndex + 8] == '"') {
            currentIndex = valueIndex + 8;
            return Double.POSITIVE_INFINITY;
        }
        throw createException("Invalid double number");
    }

    private boolean matchesInfinity(int index) {
        byte b = buffer[index];
        return (b == 'I' || b == 'i')
                && buffer[index + 1] == 'n'
                && buffer[index + 2] == 'f'
                && buffer[index + 3] == 'i'
                && buffer[index + 4] == 'n'
                && buffer[index + 5] == 'i'
                && buffer[index + 6] == 't'
                && buffer[index + 7] == 'y';
    }

    @Override
    public BigInteger readBigInteger() {
        boolean inString = false;
        int start = currentIndex;
        if (buffer[start] == '"') {
            ensure(1);
            start = ++currentIndex;
            inString = true;
        }
        try {
            BigInteger bigInteger = bigIntegerValue(start);
            if (inString) {
                ensure(1);
                if (buffer[++currentIndex] != '"') {
                    throw createException("Expected the end of the string", buffer[currentIndex]);
                }
            }
            return bigInteger;
        } catch (NumberFormatException ex) {
            throw createException("Invalid number", ex);
        }
    }

    private BigInteger bigIntegerValue(int start) {
        byte first = buffer[start];
        int digitsStart = first == '-' || first == '+' ? start + 1 : start;
        int i = digitsStart;
        long value = 0;
        int limit = digitsStart + Math.min(bufferLength - digitsStart, 18);
        while (limit - i >= Long.BYTES) {
            long chunk = (long) LONG_LE.get(buffer, i);
            long digits = chunk - ASCII_ZEROES;
            long stop = nonDigitMask(chunk, digits);
            if (stop != 0) {
                int count = Long.numberOfTrailingZeros(stop) / Byte.SIZE;
                if (count != 0) {
                    long padded = digits << ((Long.BYTES - count) * Byte.SIZE);
                    value = value * POWERS_OF_TEN[count] + combineEightDigits(padded);
                    i += count;
                }
                break;
            }
            value = value * EIGHT_DIGITS + combineEightDigits(digits);
            i += Long.BYTES;
        }
        while (i < limit) {
            int digit = buffer[i] - '0';
            if (digit < 0 || digit > 9) {
                break;
            }
            value = value * 10 + digit;
            i++;
        }
        if (i > digitsStart && (i == bufferLength || (buffer[i] >= 0 && !VALID_NUMBER_PARTS[buffer[i]]))) {
            currentIndex = i - 1;
            return BigInteger.valueOf(first == '-' ? -value : value);
        }
        if (i - digitsStart == 18 && buffer[i] >= '0' && buffer[i] <= '9') {
            return wideBigInteger(start, i, value, first == '-');
        }
        return fullBigInteger(start, i);
    }

    private BigInteger fullBigInteger(int start, int index) {
        currentIndex = index;
        skipNumber();
        return new BigInteger(new String(buffer, start, currentIndex - start + 1, StandardCharsets.US_ASCII));
    }

    private BigInteger wideBigInteger(int start, int index, long low, boolean negative) {
        // The first 18 digits are already in low. Another 20 still fit in two words.
        int limit = index + Math.min(bufferLength - index, 20);
        long high = 0;
        int group;
        while (limit - index >= Long.BYTES && (group = parseEightDigits(index)) >= 0) {
            high = high * EIGHT_DIGITS + Math.unsignedMultiplyHigh(low, EIGHT_DIGITS);
            low = low * EIGHT_DIGITS + group;
            if (Long.compareUnsigned(low, group) < 0) {
                high++;
            }
            index += Long.BYTES;
        }
        // A short final block contains at most seven digits.
        int factor = 1;
        int tail = 0;
        while (index < limit) {
            int digit = buffer[index] - '0';
            if (digit < 0 || digit > 9) {
                break;
            }
            tail = tail * 10 + digit;
            factor *= 10;
            index++;
        }
        if (index < bufferLength && (buffer[index] < 0 || VALID_NUMBER_PARTS[buffer[index]])) {
            return fullBigInteger(start, index);
        }
        high = high * factor + Math.unsignedMultiplyHigh(low, factor);
        low = low * factor + tail;
        if (Long.compareUnsigned(low, tail) < 0) {
            high++;
        }
        currentIndex = index - 1;
        return bigIntegerMagnitude(high, low, negative);
    }

    @Override
    public BigDecimal readBigDecimal() {
        BigDecimal compactValue = tryReadCompactBigDecimal();
        if (compactValue != null) {
            return compactValue;
        }
        if (buffer[currentIndex] != '"') {
            BigDecimal wide = wideDecimalValue(currentIndex, bufferLength);
            if (wide != null) {
                return wide;
            }
        }

        boolean inString = false;
        if (buffer[currentIndex] == '"') {
            ensure(1);
            currentIndex++;
            inString = true;
            int start = currentIndex;
            // Allow 38 coefficient digits, a sign and point, an exponent with nine digits and its sign, and the quote.
            int limit = start + Math.min(bufferLength - start, 52);
            int end = nextPlainStringEvent(buffer, start, limit);
            if (end < limit && buffer[end] == '"') {
                // Longer text cannot fit the compact coefficient and exponent scanner.
                BigDecimal quoted = end - start <= 32 ? tryReadCompactBigDecimal() : null;
                if (quoted == null) {
                    quoted = wideDecimalValue(start, end);
                }
                if (quoted != null) {
                    if (currentIndex + 1 == end) {
                        currentIndex = end;
                        return quoted;
                    }
                    // A valid prefix does not consume an invalid quoted value.
                    currentIndex = start;
                }
            }
        }
        int length = copyNumberToStringBuffer();
        char first = stringBuffer[0];
        char last = stringBuffer[length - 1];
        if (first == '.') {
            throw createException("Invalid number: leading decimal point");
        } else if (last == '.') {
            throw createException("Invalid number: trailing decimal point");
        } else if (first == '+') {
            throw createException("Invalid number: leading plus sign");
        } else if (first == '-' && length > 1) {
            char second = stringBuffer[1];
            if (second == '.') {
                throw createException("Invalid number: leading minus sign followed by decimal point");
            }
        }
        try {
            BigDecimal bigDecimal = new BigDecimal(stringBuffer, 0, length);
            if (inString) {
                ensure(1);
                if (buffer[++currentIndex] != '"') {
                    throw createException("Expected the end of the string", buffer[currentIndex]);
                }
            }
            return bigDecimal;
        } catch (NumberFormatException ex) {
            throw createException("Invalid number", ex);
        }
    }

    private BigDecimal tryReadCompactBigDecimal() {
        int index = currentIndex;
        boolean negative = buffer[index] == '-';
        if (negative && ++index == bufferLength) {
            return null;
        }
        byte b = buffer[index];
        if (b < '0' || b > '9') {
            return null;
        }

        int first = index;
        int limit = index + Math.min(bufferLength - index, 19);
        long coefficient = 0;
        int fraction = -1;
        while (index < limit) {
            b = buffer[index];
            if (b >= '0' && b <= '9') {
                coefficient = coefficient * 10 + (b - '0');
                index++;
            } else if (b == '.' && fraction < 0 && index + 1 < bufferLength
                    && buffer[index + 1] >= '0' && buffer[index + 1] <= '9') {
                fraction = ++index;
            } else {
                break;
            }
        }
        // Nineteen digits fit in an unsigned long; only this boundary needs a signed magnitude check.
        if (index - first == 19 && fraction < 0
                && Long.compareUnsigned(coefficient, negative ? Long.MIN_VALUE : Long.MAX_VALUE) > 0) {
            return null;
        }
        long signed = negative ? -coefficient : coefficient;
        int scale = fraction < 0 ? 0 : index - fraction;
        if (index < bufferLength) {
            b = buffer[index];
            if (b == 'e' || b == 'E') {
                return compactDecimalExponent(index + 1, signed, scale);
            }
            if (b < 0 || VALID_NUMBER_PARTS[b]) {
                return null;
            }
        }
        currentIndex = index - 1;
        return BigDecimal.valueOf(signed, scale);
    }

    @Override
    public byte[] readBinary() {
        if (currentByte() != '\"') {
            throw createException("Binary data should be in a Base64 format and enclosed with double quotes", currentByte());
        }
        int start = currentIndex + 1;
        skipString();
        int length = currentIndex - start;
        try {
            ByteBuffer decoded = Base64.getDecoder().decode(ByteBuffer.wrap(buffer, start, length));
            if (decoded.hasArray() && decoded.arrayOffset() + decoded.position() == 0
                    && decoded.remaining() == decoded.array().length) {
                return decoded.array();
            }
            byte[] result = new byte[decoded.remaining()];
            decoded.get(result);
            return result;
        } catch (IllegalArgumentException e) {
            throw createException("Invalid Base64 value", e);
        }
    }

    void ensure(int amount) {
        if (currentIndex + amount >= bufferLength) {
            throw createException("There is not enough data to be read. Incomplete JSON");
        }
    }

    @Override
    public boolean checkNull() {
        if (currentByte() == 'n') {
            ensure(3);
            if (buffer[++currentIndex] == 'u'
                    && buffer[++currentIndex] == 'l'
                    && buffer[++currentIndex] == 'l') {
                return true;
            }
            throw createException("Unexpected value in JSON");
        }
        return false;
    }

    @Override
    @SuppressWarnings("checkstyle:MethodLength") // unrolled on purpose for the hot ASCII-key path
    public int readStringAsHash() {
        if (buffer[currentIndex] != '"') {
            throw createException("Hash calculation is intended only for String values");
        }
        int index = currentIndex + 1;
        int fnv1aHash = FNV_OFFSET_BASIS;
        // JSON object keys are typically short ASCII names, so handle the first 16 bytes without loop overhead.
        if (index + 15 < bufferLength) {
            byte b = buffer[index];
            if (b == '"') {
                currentIndex = index;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 1];
            if (b == '"') {
                currentIndex = index + 1;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 1, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 2];
            if (b == '"') {
                currentIndex = index + 2;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 2, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 3];
            if (b == '"') {
                currentIndex = index + 3;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 3, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 4];
            if (b == '"') {
                currentIndex = index + 4;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 4, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 5];
            if (b == '"') {
                currentIndex = index + 5;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 5, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 6];
            if (b == '"') {
                currentIndex = index + 6;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 6, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 7];
            if (b == '"') {
                currentIndex = index + 7;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 7, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 8];
            if (b == '"') {
                currentIndex = index + 8;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 8, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 9];
            if (b == '"') {
                currentIndex = index + 9;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 9, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 10];
            if (b == '"') {
                currentIndex = index + 10;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 10, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 11];
            if (b == '"') {
                currentIndex = index + 11;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 11, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 12];
            if (b == '"') {
                currentIndex = index + 12;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 12, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 13];
            if (b == '"') {
                currentIndex = index + 13;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 13, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 14];
            if (b == '"') {
                currentIndex = index + 14;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 14, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);

            b = buffer[index + 15];
            if (b == '"') {
                currentIndex = index + 15;
                return fnv1aHash;
            }
            if (b == '\\' || b < 0) {
                return continueStringAsHash(index + 15, fnv1aHash);
            }
            fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);
            index += 16;
        }
        return continueStringAsHash(index, fnv1aHash);
    }

    private int continueStringAsHash(int index, int fnv1aHash) {
        while (index < bufferLength) {
            byte b = buffer[index];
            if (b == '"') {
                currentIndex = index;
                return fnv1aHash;
            }
            if (b == '\\') {
                currentIndex = index;
                return readEscapedStringAsHash(fnv1aHash);
            }
            if (b >= 0) {
                fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);
                index++;
            } else {
                currentIndex = index;
                fnv1aHash = hashUtf8Bytes(fnv1aHash, b);
                index = currentIndex + 1;
            }
        }
        throw createException("Unexpected end of string value. Probably incomplete JSON");
    }

    private int readEscapedStringAsHash(int fnv1aHash) {
        char highSurrogate = 0;
        for (; currentIndex < bufferLength; currentIndex++) {
            byte b = buffer[currentIndex];
            if (b == '\\') {
                char escaped = readEscapedCodeUnit();
                if (Character.isHighSurrogate(escaped)) {
                    if (highSurrogate != 0) {
                        throw createException("A high surrogate must always be followed by a low surrogate");
                    }
                    highSurrogate = escaped;
                } else if (Character.isLowSurrogate(escaped)) {
                    if (highSurrogate == 0) {
                        throw createException("A low surrogate must always follow a high surrogate");
                    }
                    fnv1aHash = hashUtf8CodePoint(fnv1aHash, Character.toCodePoint(highSurrogate, escaped));
                    highSurrogate = 0;
                } else {
                    if (highSurrogate != 0) {
                        throw createException("Low surrogate was expected to follow the high surrogate, "
                                                      + "but found " + Parsers.toPrintableForm(escaped));
                    }
                    fnv1aHash = hashUtf8CodePoint(fnv1aHash, escaped);
                }
            } else if (highSurrogate != 0) {
                throw createException("Low surrogate must follow the high surrogate.", b);
            } else if (b == '"') {
                return fnv1aHash;
            } else if (b >= 0) {
                fnv1aHash = updateFnv1aHash(fnv1aHash, b & 0xFF);
            } else {
                fnv1aHash = hashUtf8Bytes(fnv1aHash, b);
            }
        }
        throw createException("End of the string expected. Incomplete JSON");
    }

    private char readEscapedCodeUnit() {
        if (!hasNext()) {
            throw createException("Error while processing an escaped string sequence. Incomplete JSON");
        }
        byte b = buffer[++currentIndex];
        return switch (b) {
            case '\\', '"', '/' -> (char) b;
            case 'b' -> '\b';
            case 't' -> '\t';
            case 'n' -> '\n';
            case 'f' -> '\f';
            case 'r' -> '\r';
            case 'u' -> {
                ensure(4);
                yield (char) (
                        (Parsers.translateHex(buffer[++currentIndex], this) << 12)
                                + (Parsers.translateHex(buffer[++currentIndex], this) << 8)
                                + (Parsers.translateHex(buffer[++currentIndex], this) << 4)
                                + Parsers.translateHex(buffer[++currentIndex], this));
            }
            default -> throw createException("Invalid escaped value", b);
        };
    }

    private int hashUtf8Bytes(int fnv1aHash, byte currentByte) {
        fnv1aHash = updateFnv1aHash(fnv1aHash, currentByte & 0xFF);
        if ((currentByte & 0xE0) == 0xC0) {
            ensure(1);
            byte second = readNextByte();
            Parsers.decodeUtf8TwoByte(currentByte, second, this);
            fnv1aHash = updateFnv1aHash(fnv1aHash, second & 0xFF);
            return fnv1aHash;
        }
        if ((currentByte & 0xF0) == 0xE0) {
            ensure(2);
            byte second = buffer[++currentIndex];
            byte third = buffer[++currentIndex];
            Parsers.decodeUtf8ThreeByte(currentByte, second, third, this);
            fnv1aHash = updateFnv1aHash(fnv1aHash, second & 0xFF);
            fnv1aHash = updateFnv1aHash(fnv1aHash, third & 0xFF);
            return fnv1aHash;
        }
        if ((currentByte & 0xF8) == 0xF0) {
            ensure(3);
            byte b2 = buffer[++currentIndex];
            byte b3 = buffer[++currentIndex];
            byte b4 = buffer[++currentIndex];
            Parsers.decodeUtf8FourByte(currentByte, b2, b3, b4, this);
            fnv1aHash = updateFnv1aHash(fnv1aHash, b2 & 0xFF);
            fnv1aHash = updateFnv1aHash(fnv1aHash, b3 & 0xFF);
            fnv1aHash = updateFnv1aHash(fnv1aHash, b4 & 0xFF);
            return fnv1aHash;
        }
        throw createException("Invalid UTF-8 byte", currentByte);
    }

    private static int hashUtf8CodePoint(int fnv1aHash, int codePoint) {
        if (codePoint <= 0x7F) {
            return updateFnv1aHash(fnv1aHash, codePoint);
        }
        if (codePoint <= 0x7FF) {
            fnv1aHash = updateFnv1aHash(fnv1aHash, 0xC0 | (codePoint >> 6));
            return updateFnv1aHash(fnv1aHash, 0x80 | (codePoint & 0x3F));
        }
        if (codePoint <= 0xFFFF) {
            fnv1aHash = updateFnv1aHash(fnv1aHash, 0xE0 | (codePoint >> 12));
            fnv1aHash = updateFnv1aHash(fnv1aHash, 0x80 | ((codePoint >> 6) & 0x3F));
            return updateFnv1aHash(fnv1aHash, 0x80 | (codePoint & 0x3F));
        }
        fnv1aHash = updateFnv1aHash(fnv1aHash, 0xF0 | (codePoint >> 18));
        fnv1aHash = updateFnv1aHash(fnv1aHash, 0x80 | ((codePoint >> 12) & 0x3F));
        fnv1aHash = updateFnv1aHash(fnv1aHash, 0x80 | ((codePoint >> 6) & 0x3F));
        return updateFnv1aHash(fnv1aHash, 0x80 | (codePoint & 0x3F));
    }

    private static int updateFnv1aHash(int fnv1aHash, int unsignedByte) {
        fnv1aHash ^= unsignedByte;
        fnv1aHash *= FNV_PRIME;
        return fnv1aHash;
    }

    static int fnv1aHashUtf8(String value) {
        int fnvHash = FNV_OFFSET_BASIS;
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            fnvHash = updateFnv1aHash(fnvHash, b & 0xFF);
        }
        return fnvHash;
    }

    @Override
    public JsonException createException(String message) {
        clearMark();
        return new JsonDecodingException(exceptionMessage(message));
    }

    @Override
    public JsonException createException(String message, Exception e) {
        clearMark();
        return new JsonDecodingException(exceptionMessage(message), e);
    }

    private String exceptionMessage(String message) {
        int start = Math.max(currentIndex - 10, 0);
        int length = Math.min(currentIndex + 10, bufferLength - start);
        int dataIndex = currentIndex - start;
        BufferData bufferData = BufferData.create(buffer, start, length);

        return message + "\n"
                + "Error at JSON index: " + currentIndex + "\n"
                + "Data index: " + dataIndex + "\n"
                + "Data: \n"
                + bufferData.debugDataHex(false);
    }

    @Override
    public void mark() {
        if (replayMarked) {
            throw new IllegalStateException("Parser has already been marked for replaying. "
                                                    + "Cant do it twice without consuming the mark with either "
                                                    + "clearMark or resetToMark methods");
        }
        replayMarked = true;
        mark = currentIndex;
    }

    @Override
    public void clearMark() {
        replayMarked = false;
        mark = -1;
    }

    @Override
    public void resetToMark() {
        if (replayMarked) {
            replayMarked = false;
            currentIndex = mark;
        } else {
            throw new IllegalStateException("Parser tried to reset to the marked place, but no mark was found");
        }
    }

    @Override
    public void skip() {
        switch (currentByte()) {
        case '"':
            skipStringValue();
            break;
        case '{':
            skipObject();
            break;
        case '[':
            skipArray();
            break;
        case '-':
        case '0':
        case '1':
        case '2':
        case '3':
        case '4':
        case '5':
        case '6':
        case '7':
        case '8':
        case '9':
            skipNumberValue();
            break;
        case 't':
            skipLiteral(3, TRUE_WORD);
            break;
        case 'f':
            skipLiteral(4, FALSE_SUFFIX);
            break;
        case 'n':
            skipLiteral(3, NULL_WORD);
            break;
        default:
            throw createException("Invalid JSON value to skip", currentByte());
        }
    }

    void skipString() {
        boolean isEscaped = false;
        int start = currentIndex + 1;
        if (bufferLength - start > 128) {
            int prefixEnd = start + 128;
            start = nextPlainStringEvent(buffer, start, prefixEnd);
            if (start == prefixEnd) {
                start = rawQuoteOrTail(prefixEnd);
            }
        } else {
            start = nextPlainStringEvent(buffer, start, bufferLength);
        }
        for (int index = start; index < this.bufferLength; index++) {
            byte b = this.buffer[index];
            if (b == '\\') {
                isEscaped = !isEscaped;
                continue;
            } else if (b == '"') {
                if (!isEscaped) {
                    this.currentIndex = index;
                    return;
                }
            }
            isEscaped = false;
        }
        throw createException("Unexpected end of string. Incomplete JSON or incorrect use of the skip method");
    }

    void skipNumber() {
        byte b;
        for (int index = this.currentIndex; index < this.bufferLength; index++) {
            b = this.buffer[index];
            //we do not need to validate whether this is a valid number since we are not processing it.
            //simply skip until you find any non-numeric bound character
            if (!VALID_NUMBER_PARTS[b]) {
                this.currentIndex = index - 1;
                return;
            }
        }
        this.currentIndex = this.bufferLength - 1;
    }

    @Override
    char processEscapedSequence() {
        if (!hasNext()) {
            throw createException("Error while processing an escaped string sequence. Incomplete JSON");
        }
        byte b = buffer[++currentIndex];
        if (expectsLowSurrogate() && b != 'u') {
            throw createException("Low surrogate must follow the high surrogate.", b);
        }
        switch (b) {
        case '\\':
        case '"':
        case '/':
            return (char) b;
        case 'b':
            return '\b';
        case 't':
            return '\t';
        case 'n':
            return '\n';
        case 'f':
            return '\f';
        case 'r':
            return '\r';
        case 'u':
            ensure(4); // Need 4 hex digits
            int codeUnit = escapedCodeUnit(buffer, currentIndex + 1);
            if (codeUnit < 0) {
                // Use the ordinary digit decoder to report the first invalid input byte.
                for (int i = 0; i < 4; i++) {
                    Parsers.translateHex(buffer[++currentIndex], this);
                }
            } else {
                currentIndex += 4;
            }
            char tmp = (char) codeUnit;
            // Handle JSON's UTF-16 surrogate pair encoding (\\uXXXX\\uYYYY for code points > U+FFFF)
            if (Character.isHighSurrogate(tmp)) {
                // High surrogate: must be followed by a low surrogate
                if (expectsLowSurrogate()) {
                    throw createException("A high surrogate must always be followed by a low surrogate");
                } else {
                    expectLowSurrogate(true); // Expect low surrogate next
                }
            } else if (Character.isLowSurrogate(tmp)) {
                // Low surrogate: must follow a high surrogate
                if (expectsLowSurrogate()) {
                    expectLowSurrogate(false); // Pair complete
                } else {
                    throw createException("A low surrogate must always follow a high surrogate");
                }
            } else if (expectsLowSurrogate()) {
                // Expected low surrogate but got neither high nor low
                throw createException("Low surrogate was expected to follow the high surrogate, "
                                              + "but found " + Parsers.toPrintableForm(tmp));
            }
            return tmp;
        default:
            throw createException("Invalid escaped value", b);
        }
    }

    /**
     * Decodes a UTF-8 encoded byte sequence into one or more UTF-16 characters (using surrogates for Unicode code points above
     * U+FFFF).
     * This method handles variable-length UTF-8 sequences (2, 3, or 4 bytes) as defined by RFC 3629.
     *
     * UTF-8 encoding uses variable byte sequences to represent Unicode code points:
     * - 2-byte sequences (110xxxxx 10yyyyyy): represent code points U+0080 to U+07FF
     * - 3-byte sequences (1110xxxx 10yyyyyy 10zzzzzz): represent code points U+0800 to U+FFFF
     * - 4-byte sequences (11110www 10xxxxxx 10yyyyyy 10zzzzzz): represent code points U+10000 to U+10FFFF
     *
     * For code points above U+FFFF, this method converts them to UTF-16 surrogate pairs since Java's char type
     * can only represent values up to U+FFFF. The conversion follows the standard UTF-16 encoding scheme:
     * - Subtract 0x10000 from the code point to get a 20-bit value
     * - High surrogate = (value >> 10) + 0xD800 (takes the upper 10 bits)
     * - Low surrogate = (value & 0x3FF) + 0xDC00 (takes the lower 10 bits)
     *
     * @param position the current position in the string buffer to write the decoded characters
     * @param currentByte the first byte of the UTF-8 sequence (must have high bit set, indicating multibyte sequence)
     * @return the new position in the string buffer after writing the decoded characters
     * @throws JsonException if the UTF-8 sequence is invalid, incomplete, or represents an out-of-range code point
     */
    int decodeUtf8(int position, byte currentByte) {
        int codePoint = readUtf8CodePoint(currentByte);
        if (codePoint >= 0x10000) {
            codePoint -= 0x10000;
            stringBuffer[position++] = (char) ((codePoint >> 10) + 0xD800);
            if (position == stringBufferLength) {
                increaseStringBuffer();
            }
            stringBuffer[position++] = (char) ((codePoint & 0x3FF) + 0xDC00);
        } else {
            stringBuffer[position++] = (char) codePoint;
        }
        return position;
    }

    void increaseStringBuffer() {
        increaseStringBuffer(stringBufferLength * 2);
    }

    private void increaseStringBuffer(int size) {
        stringBufferLength = size;
        char[] newBuf = new char[stringBufferLength];
        if (stringBuffer != null) {
            System.arraycopy(stringBuffer, 0, newBuf, 0, stringBuffer.length);
        }
        stringBuffer = newBuf;
    }

    private void ensureStringBuffer() {
        if (stringBuffer == null) {
            stringBuffer = new char[stringBufferLength];
        }
    }

    /**
     * Decodes a UTF-8 encoded byte sequence into a single char, rejecting code points that require UTF-16 surrogates.
     * This method handles the same UTF-8 sequences as decodeUtf8(), but is designed for contexts where only single chars
     * are acceptable (e.g., readChar() method). If a 4-byte UTF-8 sequence would produce a code point above U+FFFF
     * that requires surrogate pairs, it throws an exception instead of converting.
     *
     * The decoding process follows the same UTF-8 rules as decodeUtf8(), extracting payload bits from continuation bytes
     * (which always start with 10xxxxxx) and assembling them with the leading byte. However, unlike decodeUtf8(),
     * this method ensures the final code point can be represented as a single Java char (U+0000 to U+FFFF).
     *
     * @param currentByte the first byte of the UTF-8 sequence (must have high bit set, indicating multibyte sequence)
     * @return the decoded char value if the code point fits in a single char
     * @throws JsonException if the UTF-8 sequence is invalid, incomplete, or represents a code point that would require
     * surrogates
     */
    private char decodeUtf8ToChar(byte currentByte) {
        int codePoint = readUtf8CodePoint(currentByte);
        if (codePoint >= 0x10000) {
            throw createException("UTF-16 high and low surrogates cannot be represented as a single char");
        }
        return (char) codePoint;
    }

    private byte parseByte(boolean negative) {
        int digit1 = WHOLE_NUMBER_PARTS[currentByte() & 0xFF];
        if (digit1 < 0) {
            throw createException("Expected number", currentByte());
        }
        if (currentIndex + 4 < bufferLength) {
            int digit2 = WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF];
            if (digit2 < 0) {
                skipRemaining(digit2);
                return (byte) digit1;
            }
            int digit3 = WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF];
            int possibleResult = digit1 * 10 + digit2;
            if (digit3 < 0) {
                skipRemaining(digit3);
                return (byte) possibleResult;
            }
            int digit4 = WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF];
            if (digit4 < 0) {
                skipRemaining(digit4);
                if (negative) {
                    if (-possibleResult > -BYTE_SIZE_BORDER || (-possibleResult == -BYTE_SIZE_BORDER && digit3 <= 8)) {
                        return (byte) (possibleResult * 10 + digit3);
                    }
                } else if (possibleResult < BYTE_SIZE_BORDER || (possibleResult == BYTE_SIZE_BORDER && digit3 <= 7)) {
                    return (byte) (possibleResult * 10 + digit3);
                }
            }
            throw createException("The number is too big for a byte value");
        }
        boolean hasNext = hasNext();
        int digit2 = hasNext ? WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF] : -1;
        if (digit2 < 0) {
            if (hasNext) {
                skipRemaining(digit2);
            }
            return (byte) digit1;
        }
        hasNext = hasNext();
        int digit3 = hasNext ? WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF] : -1;
        int possibleResult = digit1 * 10 + digit2;
        if (digit3 < 0) {
            if (hasNext) {
                skipRemaining(digit3);
            }
            return (byte) possibleResult;
        }
        hasNext = hasNext();
        int digit4 = hasNext ? WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF] : -1;
        if (digit4 < 0) {
            if (hasNext) {
                skipRemaining(digit4);
            }
            if (negative) {
                if (-possibleResult > -BYTE_SIZE_BORDER || (-possibleResult == -BYTE_SIZE_BORDER && digit3 <= 8)) {
                    return (byte) (possibleResult * 10 + digit3);
                }
            } else if (possibleResult < BYTE_SIZE_BORDER || (possibleResult == BYTE_SIZE_BORDER && digit3 <= 7)) {
                return (byte) (possibleResult * 10 + digit3);
            }
        }
        throw createException("The number is too big for a byte value");
    }

    private short parseShort(boolean negative) {
        int start = currentIndex;
        int value = WHOLE_NUMBER_PARTS[buffer[start] & 0xFF];
        if (value < 0) {
            throw createException("Expected number", buffer[start]);
        }
        int index = start + 1;
        if (bufferLength - start >= Integer.BYTES) {
            int raw = intWord(buffer, start);
            int digits = raw - (int) ASCII_ZEROES;
            if (((digits | ((int) ASCII_NINES - raw)) & 0x80808080) == 0) {
                // Fold four little-endian digits into two decimal pairs.
                int pairs = (digits * 10 + (digits >>> Byte.SIZE)) & 0x00FF00FF;
                value = (pairs & 0xFF) * 100 + (pairs >>> 16);
                index = start + Integer.BYTES;
            }
        }
        while (index < bufferLength) {
            int digit = WHOLE_NUMBER_PARTS[buffer[index] & 0xFF];
            if (digit < 0) {
                currentIndex = index;
                skipRemaining(digit);
                break;
            }
            if (index - start == 5) {
                currentIndex = index;
                throw createException("The number is too big for a short value");
            }
            value = value * 10 + digit;
            index++;
        }
        if (index == bufferLength) {
            // A root number can end at the logical input limit without a delimiter.
            currentIndex = index - 1;
        }
        if (value > Short.MAX_VALUE + (negative ? 1 : 0)) {
            throw createException("The number is too big for a short value");
        }
        return (short) value;
    }

    private int parseInt(boolean negative) {
        if (currentIndex + 11 < bufferLength) {
            return parseIntFast(negative);
        }
        int digit1 = WHOLE_NUMBER_PARTS[currentByte()];
        if (digit1 < 0) {
            throw createException("Expected number", currentByte());
        }
        boolean hasNext = hasNext();
        int digit2 = hasNext ? WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF] : -1;
        if (digit2 < 0) {
            if (hasNext) {
                skipRemaining(digit2);
            }
            return digit1;
        }
        hasNext = hasNext();
        int digit3 = hasNext ? WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF] : -1;
        if (digit3 < 0) {
            if (hasNext) {
                skipRemaining(digit3);
            }
            return digit1 * 10 + digit2;
        }
        hasNext = hasNext();
        int digit4 = hasNext ? WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF] : -1;
        if (digit4 < 0) {
            if (hasNext) {
                skipRemaining(digit4);
            }
            return digit1 * 100
                    + digit2 * 10
                    + digit3;
        }
        hasNext = hasNext();
        int digit5 = hasNext ? WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF] : -1;
        if (digit5 < 0) {
            if (hasNext) {
                skipRemaining(digit5);
            }
            return digit1 * 1000
                    + digit2 * 100
                    + digit3 * 10
                    + digit4;
        }
        hasNext = hasNext();
        int digit6 = hasNext ? WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF] : -1;
        if (digit6 < 0) {
            if (hasNext) {
                skipRemaining(digit6);
            }
            return digit1 * 10000
                    + digit2 * 1000
                    + digit3 * 100
                    + digit4 * 10
                    + digit5;
        }
        hasNext = hasNext();
        int digit7 = hasNext ? WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF] : -1;
        if (digit7 < 0) {
            if (hasNext) {
                skipRemaining(digit7);
            }
            return digit1 * 100000
                    + digit2 * 10000
                    + digit3 * 1000
                    + digit4 * 100
                    + digit5 * 10
                    + digit6;
        }
        hasNext = hasNext();
        int digit8 = hasNext ? WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF] : -1;
        if (digit8 < 0) {
            if (hasNext) {
                skipRemaining(digit8);
            }
            return digit1 * 1000000
                    + digit2 * 100000
                    + digit3 * 10000
                    + digit4 * 1000
                    + digit5 * 100
                    + digit6 * 10
                    + digit7;
        }
        hasNext = hasNext();
        int digit9 = hasNext ? WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF] : -1;
        if (digit9 < 0) {
            if (hasNext) {
                skipRemaining(digit9);
            }
            return digit1 * 10000000
                    + digit2 * 1000000
                    + digit3 * 100000
                    + digit4 * 10000
                    + digit5 * 1000
                    + digit6 * 100
                    + digit7 * 10
                    + digit8;
        }
        hasNext = hasNext();
        int digit10 = hasNext ? WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF] : -1;
        int possibleResult = digit1 * 100000000
                + digit2 * 10000000
                + digit3 * 1000000
                + digit4 * 100000
                + digit5 * 10000
                + digit6 * 1000
                + digit7 * 100
                + digit8 * 10
                + digit9;
        if (digit10 < 0) {
            if (hasNext) {
                skipRemaining(digit10);
            }
            return possibleResult;
        }
        hasNext = hasNext();
        int digit11 = hasNext ? WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF] : -1;
        if (digit11 < 0) {
            if (hasNext) {
                skipRemaining(digit11);
            }
            // Check for overflow before adding the last digit
            // INT_SIZE_BORDER = Integer.MAX_VALUE / 10 = 214748364
            // For positive: possibleResult < 214748364 or (== and digit10 <= 7) since 2147483647 is max
            // For negative: -possibleResult > -214748364 or (== and digit10 <= 8) since -2147483648 is min
            if (negative) {
                if (-possibleResult > -INT_SIZE_BORDER || (-possibleResult == -INT_SIZE_BORDER && digit10 <= 8)) {
                    return possibleResult * 10 + digit10;
                }
            } else if (possibleResult < INT_SIZE_BORDER || (possibleResult == INT_SIZE_BORDER && digit10 <= 7)) {
                return possibleResult * 10 + digit10;
            }
        }
        throw createException("The number is too big for an int value");
    }

    private int parseIntFast(boolean negative) {
        int digit1 = WHOLE_NUMBER_PARTS[currentByte() & 0xFF];
        if (digit1 < 0) {
            throw createException("Expected number", currentByte());
        }
        int digit2 = WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF];
        if (digit2 < 0) {
            skipRemaining(digit2);
            return digit1;
        }
        int digit3 = WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF];
        if (digit3 < 0) {
            skipRemaining(digit3);
            return digit1 * 10 + digit2;
        }
        int digit4 = WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF];
        if (digit4 < 0) {
            skipRemaining(digit4);
            return digit1 * 100
                    + digit2 * 10
                    + digit3;
        }
        int digit5 = WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF];
        if (digit5 < 0) {
            skipRemaining(digit5);
            return digit1 * 1000
                    + digit2 * 100
                    + digit3 * 10
                    + digit4;
        }
        int digit6 = WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF];
        if (digit6 < 0) {
            skipRemaining(digit6);
            return digit1 * 10000
                    + digit2 * 1000
                    + digit3 * 100
                    + digit4 * 10
                    + digit5;
        }
        int digit7 = WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF];
        if (digit7 < 0) {
            skipRemaining(digit7);
            return digit1 * 100000
                    + digit2 * 10000
                    + digit3 * 1000
                    + digit4 * 100
                    + digit5 * 10
                    + digit6;
        }
        int digit8 = WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF];
        if (digit8 < 0) {
            skipRemaining(digit8);
            return digit1 * 1000000
                    + digit2 * 100000
                    + digit3 * 10000
                    + digit4 * 1000
                    + digit5 * 100
                    + digit6 * 10
                    + digit7;
        }
        int digit9 = WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF];
        if (digit9 < 0) {
            skipRemaining(digit9);
            return digit1 * 10000000
                    + digit2 * 1000000
                    + digit3 * 100000
                    + digit4 * 10000
                    + digit5 * 1000
                    + digit6 * 100
                    + digit7 * 10
                    + digit8;
        }
        int digit10 = WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF];
        int possibleResult = digit1 * 100000000
                + digit2 * 10000000
                + digit3 * 1000000
                + digit4 * 100000
                + digit5 * 10000
                + digit6 * 1000
                + digit7 * 100
                + digit8 * 10
                + digit9;
        if (digit10 < 0) {
            skipRemaining(digit10);
            return possibleResult;
        }
        int digit11 = WHOLE_NUMBER_PARTS[buffer[++currentIndex] & 0xFF];
        if (digit11 < 0) {
            skipRemaining(digit11);
            if (negative) {
                if (-possibleResult > -INT_SIZE_BORDER || (-possibleResult == -INT_SIZE_BORDER && digit10 <= 8)) {
                    return possibleResult * 10 + digit10;
                }
            } else if (possibleResult < INT_SIZE_BORDER || (possibleResult == INT_SIZE_BORDER && digit10 <= 7)) {
                return possibleResult * 10 + digit10;
            }
        }
        throw createException("The number is too big for an int value");
    }

    private long parseLong(boolean negative) {
        int start = currentIndex;
        if (start >= bufferLength) {
            throw createException("Expected number");
        }
        int first = buffer[start] - '0';
        if (first < 0 || first > 9) {
            throw createException("Expected number", buffer[start]);
        }
        int i = start + 1;
        if (i == bufferLength) {
            return first;
        }
        int second = buffer[i] - '0';
        if (second < 0 || second > 9) {
            return finishLong(start, i, first);
        }
        long value = first * 10 + second;
        i++;
        if (i == bufferLength || buffer[i] < '0' || buffer[i] > '9') {
            return finishLong(start, i, value);
        }
        // Start wide reads at the original digit so common 8- and 16-digit values end at a word boundary.
        i = start;
        value = 0;
        int blockLimit = start + Math.min(bufferLength - start, 2 * Long.BYTES);
        while (blockLimit - i >= Long.BYTES) {
            long chunk = (long) LONG_LE.get(buffer, i);
            long digits = chunk - ASCII_ZEROES;
            long stop = nonDigitMask(chunk, digits);
            if (stop != 0) {
                int count = Long.numberOfTrailingZeros(stop) / Byte.SIZE;
                if (count != 0) {
                    long padded = digits << ((Long.BYTES - count) * Byte.SIZE);
                    value = value * POWERS_OF_TEN[count] + combineEightDigits(padded);
                    i += count;
                }
                return finishLong(start, i, value);
            }
            value = value * EIGHT_DIGITS + combineEightDigits(digits);
            i += Long.BYTES;
            if (i == bufferLength || buffer[i] < '0' || buffer[i] > '9') {
                return finishLong(start, i, value);
            }
        }
        while (i < bufferLength) {
            int digit = buffer[i] - '0';
            if (digit < 0 || digit > 9) {
                break;
            }
            int length = i - start;
            if (length >= 18 && (length > 18 || value > LONG_SIZE_BORDER
                    || (value == LONG_SIZE_BORDER && digit > (negative ? 8 : 7)))) {
                currentIndex = i;
                throw createException("The number is too big for a long value");
            }
            value = value * 10 + digit;
            i++;
        }
        return finishLong(start, i, value);
    }

    private long finishLong(int start, int end, long value) {
        if (start == end) {
            throw createException("Expected number");
        }
        currentIndex = end - 1;
        if (end < bufferLength && buffer[end] == '.') {
            currentIndex = end;
            skipNumber();
        }
        return value;
    }

    private int parseEightDigits(int offset) {
        long chunk = (long) LONG_LE.get(buffer, offset);
        long digits = chunk - ASCII_ZEROES;
        if (nonDigitMask(chunk, digits) != 0) {
            return -1;
        }
        return combineEightDigits(digits);
    }

    private static BigInteger bigIntegerMagnitude(long high, long low, boolean negative) {
        if (high == 0 && low >= 0) {
            return BigInteger.valueOf(negative ? -low : low);
        }
        byte[] magnitude = new byte[2 * Long.BYTES];
        LONG_LE.set(magnitude, 0, Long.reverseBytes(high));
        LONG_LE.set(magnitude, Long.BYTES, Long.reverseBytes(low));
        return new BigInteger(negative ? -1 : 1, magnitude);
    }

    private static long nonDigitMask(long chunk, long digits) {
        return (digits | (ASCII_NINES - chunk)) & BYTE_HIGH_BITS;
    }

    private static long combineDigitPairs(long digits) {
        return (digits * 10 + (digits >>> Byte.SIZE)) & 0x00FF00FF00FF00FFL;
    }

    private static int combineEightDigits(long digits) {
        long pairs = combineDigitPairs(digits);
        long quads = (pairs * 100 + (pairs >>> 16)) & 0x0000FFFF0000FFFFL;
        return (int) ((quads & 0xFFFF) * 10_000 + (quads >>> 32));
    }

    private void skipRemaining(int mark) {
        if (mark == DOT_MARK) {
            skipNumber();
        } else {
            currentIndex--;
        }
    }

    private void skipLiteral(int lastOffset, int expectedWord) {
        if (bufferLength - currentIndex > lastOffset) {
            int end = currentIndex + lastOffset;
            if (intWord(buffer, end - (Integer.BYTES - 1)) == expectedWord) {
                currentIndex = end;
                return;
            }
        }
        skipLiteralSlow();
    }

    private int copyNumberToStringBuffer() {
        ensureStringBuffer();
        int readableBytes = bufferLength - currentIndex;
        int firstRun = Math.min(stringBufferLength, readableBytes);
        stringBuffer[0] = (char) currentByte();
        int stringBuffIndex = 1;
        byte b;
        for (; stringBuffIndex < firstRun; stringBuffIndex++) {
            b = this.buffer[++currentIndex];
            if (!VALID_NUMBER_PARTS[b]) {
                currentIndex--;
                return stringBuffIndex;
            }
            stringBuffer[stringBuffIndex] = (char) b;
        }
        if (stringBuffIndex == stringBufferLength) {
            increaseStringBuffer();
        }

        while (hasNext()) {
            b = readNextByte();
            if (!VALID_NUMBER_PARTS[b]) {
                currentIndex--;
                return stringBuffIndex;
            }
            stringBuffer[stringBuffIndex++] = (char) b;
            if (stringBuffIndex == stringBufferLength) {
                increaseStringBuffer();
            }
        }
        return stringBuffIndex;
    }

    private BigDecimal wideDecimalValue(int start, int end) {
        boolean negative = buffer[start] == '-';
        int index = negative ? start + 1 : start;
        if (end - index < 19 || buffer[index] < '0' || buffer[index] > '9') {
            return null;
        }
        long high = 0;
        long low = 0;
        int digits = 0;
        int scale = 0;
        boolean fraction = false;
        while (index < end) {
            int count;
            int group;
            if (end - index >= Long.BYTES) {
                long chunk = (long) LONG_LE.get(buffer, index);
                long word = chunk - ASCII_ZEROES;
                long stop = nonDigitMask(chunk, word);
                count = Long.numberOfTrailingZeros(stop) / Byte.SIZE;
                group = count == 0 ? 0 : combineEightDigits(word << ((Long.BYTES - count) * Byte.SIZE));
            } else {
                count = 0;
                group = 0;
                while (index + count < end) {
                    int digit = buffer[index + count] - '0';
                    if (digit < 0 || digit > 9) {
                        break;
                    }
                    group = group * 10 + digit;
                    count++;
                }
            }
            if (count == 0) {
                if (!fraction && buffer[index] == '.' && index + 1 < end
                        && buffer[index + 1] >= '0' && buffer[index + 1] <= '9') {
                    fraction = true;
                    index++;
                    continue;
                }
                break;
            }
            digits += count;
            if (digits > 38) {
                return null;
            }
            long factor = count == Long.BYTES ? EIGHT_DIGITS : POWERS_OF_TEN[count];
            high = high * factor + Math.unsignedMultiplyHigh(low, factor);
            low = low * factor + group;
            if (Long.compareUnsigned(low, group) < 0) {
                high++;
            }
            if (fraction) {
                scale += count;
            }
            index += count;
        }
        if (digits < 19) {
            return null;
        }
        if (index < end && (buffer[index] == 'e' || buffer[index] == 'E')) {
            index++;
            boolean subtract = index < end && buffer[index] == '-';
            if (subtract || (index < end && buffer[index] == '+')) {
                index++;
            }
            int first = index;
            int exponent = 0;
            while (index < end) {
                int digit = buffer[index] - '0';
                if (digit < 0 || digit > 9) {
                    break;
                }
                if (index - first >= 9) {
                    return null;
                }
                exponent = exponent * 10 + digit;
                index++;
            }
            if (index == first) {
                return null;
            }
            scale += subtract ? exponent : -exponent;
        }
        if (index < end && (buffer[index] < 0 || VALID_NUMBER_PARTS[buffer[index]])) {
            return null;
        }
        currentIndex = index - 1;
        return new BigDecimal(bigIntegerMagnitude(high, low, negative), scale);
    }

    private BigDecimal compactDecimalExponent(int index, long coefficient, int scale) {
        boolean negative = index < bufferLength && buffer[index] == '-';
        if (negative || (index < bufferLength && buffer[index] == '+')) {
            index++;
        }
        int first = index;
        int exponent = 0;
        while (index < bufferLength) {
            int digit = buffer[index] - '0';
            if (digit < 0 || digit > 9) {
                if (buffer[index] < 0 || VALID_NUMBER_PARTS[buffer[index]]) {
                    return null;
                }
                break;
            }
            // Leave very large exponents and scale overflow to the general parser.
            if (index - first >= 9) {
                return null;
            }
            exponent = exponent * 10 + digit;
            index++;
        }
        long adjustedScale = (long) scale + (negative ? exponent : -exponent);
        if (index == first || adjustedScale > Integer.MAX_VALUE || adjustedScale < Integer.MIN_VALUE) {
            return null;
        }
        currentIndex = index - 1;
        return BigDecimal.valueOf(coefficient, (int) adjustedScale);
    }

    private int rawQuoteOrTail(int start) {
        int index = start;
        while (bufferLength - index >= Long.BYTES) {
            long quotes = (long) LONG_LE.get(buffer, index) ^ QUOTE_BYTES;
            long matches = (quotes - BYTE_ONES) & ~quotes & BYTE_HIGH_BITS;
            if (matches != 0) {
                index += Long.numberOfTrailingZeros(matches) / Byte.SIZE;
                break;
            }
            index += Long.BYTES;
        }
        // A trailing backslash can affect a quote in this word or its scalar tail.
        // Restart at the end of the verified plain prefix to preserve escape parity.
        return buffer[index - 1] == '\\' ? start : index;
    }

    private void skipNumberValue() {
        int end = numberEnd(buffer, currentIndex, bufferLength, NUMBER_START);
        if (end < 0) {
            requireCompleteNumber(end);
            end = bufferLength;
        }
        currentIndex = end - 1;
    }

    private void skipObject() {
        enterStructure();
        try {
            byte token = nextToken();
            if (token == '}') {
                return;
            }
            while (true) {
                if (token != '"') {
                    throw createException("Key name start expected", token);
                }
                skipStringValue();
                if (bufferLength - currentIndex > 2 && buffer[currentIndex + 1] == ':') {
                    int valueIndex = currentIndex + 2;
                    if (buffer[valueIndex] == ' ' && bufferLength - valueIndex > 1) {
                        valueIndex++;
                    }
                    if ((buffer[valueIndex] & 0xFF) > 0x20) {
                        currentIndex = valueIndex;
                    } else {
                        currentIndex++;
                        nextToken();
                    }
                } else {
                    token = nextToken();
                    if (token != ':') {
                        throw createException("Colon expected after the key", token);
                    }
                    nextToken();
                }
                if (isNumberStart(buffer[currentIndex])) {
                    skipNumberValue();
                } else {
                    skip();
                }
                token = nextToken();
                if (token == '}') {
                    return;
                }
                if (token != ',') {
                    throw createException("Comma or the end of the object expected", token);
                }
                token = nextToken();
            }
        } finally {
            exitStructure();
        }
    }

    private void skipArray() {
        enterStructure();
        try {
            byte b = nextToken();
            if (b == ']') {
                return;
            }
            if (b == '"') {
                do {
                    skipStringValue();
                    int remaining = bufferLength - currentIndex;
                    if (remaining > 2 && buffer[currentIndex + 1] == ',') {
                        int next = currentIndex + 2;
                        if (buffer[next] == ' ' && remaining > 3) {
                            next++;
                        }
                        if (buffer[next] == '"') {
                            currentIndex = next;
                            continue;
                        }
                    }
                    b = nextToken();
                    if (b == ']') {
                        return;
                    }
                    if (b != ',') {
                        throw createException("Comma or the end of the array expected", b);
                    }
                    b = nextToken();
                } while (b == '"');
            }
            if ((b >= '0' && b <= '9') || b == '-') {
                int end = numericArrayPrefix(buffer, currentIndex, bufferLength);
                if (end >= 0) {
                    currentIndex = end;
                    if (buffer[end] == ']') {
                        return;
                    }
                    nextToken();
                }
            }
            skip();
            b = nextToken();
            while (b == ',') {
                nextToken();
                skip();
                b = nextToken();
            }

            if (b != ']') {
                throw createException("Comma or the end of the array expected", b);
            }
        } finally {
            exitStructure();
        }
    }

    @FunctionalInterface
    private interface DateTimeFactory<T> {
        T create(LocalDate date, LocalTime time, ZoneOffset offset, ZoneId zone);
    }

    private static final class SingleAscii {
        private static final String[] VALUES = new String[128];

        static {
            for (int i = 0; i < VALUES.length; i++) {
                VALUES[i] = String.valueOf((char) i);
            }
        }

        private SingleAscii() {
        }
    }

    private static final class PlainFloat {
        private PlainFloat() {
        }

        private static float read(JsonParserArray parser) {
            byte[] bytes = parser.buffer;
            int start = parser.currentIndex;
            int limit = parser.bufferLength;
            boolean negative = bytes[start] == '-';
            int first = negative ? start + 1 : start;
            int index = first;
            long coefficient = 0;
            while (index < limit) {
                int digit = bytes[index] - '0';
                if (digit < 0 || digit > 9) {
                    break;
                }
                coefficient = coefficient * 10 + digit;
                index++;
            }
            if (index == first) {
                return general(parser, start);
            }
            int digits = index - first;
            int scale = 0;
            if (index < limit && bytes[index] == '.') {
                int fraction = ++index;
                while (index < limit) {
                    int digit = bytes[index] - '0';
                    if (digit < 0 || digit > 9) {
                        break;
                    }
                    coefficient = coefficient * 10 + digit;
                    index++;
                }
                scale = index - fraction;
                if (scale == 0) {
                    return general(parser, start);
                }
                digits += scale;
            }
            if (index < limit && VALID_NUMBER_PARTS[bytes[index] & 0xff]) {
                if (bytes[index] == 'e' || bytes[index] == 'E') {
                    return exponent(parser, start, index + 1, coefficient, digits, scale, negative);
                }
                return general(parser, start);
            }
            parser.currentIndex = index - 1;
            // Up to 18 digits fit in a signed long. These smaller coefficients and powers are exact as floats.
            if (digits <= 18 && coefficient <= (1 << 24) && scale <= 10) {
                float value = coefficient;
                if (scale != 0) {
                    value /= (float) POW10_DOUBLE_CACHE[scale];
                }
                return negative ? -value : value;
            }
            if (digits <= 18) {
                if (coefficient == 0) {
                    return negative ? -0.0F : 0.0F;
                }
                return DecimalScaling.toFloat(coefficient, -scale, negative, bytes, start, index);
            }
            return Float.parseFloat(new String(bytes, start, index - start, StandardCharsets.US_ASCII));
        }

        private static float exponent(JsonParserArray parser, int start, int index, long coefficient,
                                      int digits, int scale, boolean negative) {
            byte[] bytes = parser.buffer;
            int limit = parser.bufferLength;
            boolean subtract = index < limit && bytes[index] == '-';
            if (subtract || (index < limit && bytes[index] == '+')) {
                index++;
            }
            int first = index;
            int power = 0;
            while (index < limit) {
                int digit = bytes[index] - '0';
                if (digit < 0 || digit > 9) {
                    break;
                }
                // A compact coefficient has at most 18 fractional digits.
                if (power < 100) {
                    power = power * 10 + digit;
                }
                index++;
            }
            if (first == index || (index < limit && VALID_NUMBER_PARTS[bytes[index] & 0xff])) {
                return general(parser, start);
            }
            parser.currentIndex = index - 1;
            if (digits <= 18) {
                if (coefficient == 0) {
                    return negative ? -0.0F : 0.0F;
                }
                int adjusted = (subtract ? -power : power) - scale;
                // Each operand is exactly representable, so the float operation rounds only the final result.
                if (coefficient <= (1 << 24) && adjusted >= -10 && adjusted <= 10) {
                    float value = coefficient;
                    if (adjusted < 0) {
                        value /= (float) POW10_DOUBLE_CACHE[-adjusted];
                    } else {
                        value *= (float) POW10_DOUBLE_CACHE[adjusted];
                    }
                    return negative ? -value : value;
                }
                if (adjusted >= -DecimalScaling.MAX_EXPONENT && adjusted <= DecimalScaling.MAX_EXPONENT) {
                    return DecimalScaling.toFloat(coefficient, adjusted, negative, bytes, start, index);
                }
            }
            return Float.parseFloat(new String(bytes, start, index - start, StandardCharsets.US_ASCII));
        }

        private static float general(JsonParserArray parser, int start) {
            double value = parser.readDouble();
            return narrowFloat(value, parser.buffer, start, parser.currentIndex + 1);
        }
    }

}
