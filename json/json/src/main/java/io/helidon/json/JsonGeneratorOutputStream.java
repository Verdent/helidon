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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicReferenceArray;

import io.helidon.common.buffers.Bytes;

class JsonGeneratorOutputStream extends JsonGeneratorBase {

    private static final int INITIAL_BUFFER_SIZE = 128;
    private static final int MIN_CACHED_BUFFER_SIZE = 256;
    private static final int MAX_BUFFER_SIZE = 1024;
    private static final int BUFFER_CACHE_SLOTS = 32;
    private static final int BUFFER_CACHE_STRIDE = 16;
    private static final byte[] CLOSED_BUFFER = new byte[0];
    private static final AtomicReferenceArray<byte[]> BUFFER_CACHE =
            new AtomicReferenceArray<>(BUFFER_CACHE_SLOTS * BUFFER_CACHE_STRIDE);
    private static final VarHandle BUFFER_HANDLE;
    private static final VarHandle INT_VIEW = MethodHandles.byteArrayViewVarHandle(int[].class, ByteOrder.LITTLE_ENDIAN);
    private static final byte[] DIGIT_PAIRS = ("0001020304050607080910111213141516171819"
            + "2021222324252627282930313233343536373839"
            + "4041424344454647484950515253545556575859"
            + "6061626364656667686970717273747576777879"
            + "8081828384858687888990919293949596979899").getBytes(StandardCharsets.US_ASCII);
    private static final long[] NEGATIVE_POWERS_OF_TEN = {
            -1L, -10L, -100L, -1_000L,
            -10_000L, -100_000L, -1_000_000L, -10_000_000L,
            -100_000_000L, -1_000_000_000L, -10_000_000_000L, -100_000_000_000L,
            -1_000_000_000_000L, -10_000_000_000_000L, -100_000_000_000_000L, -1_000_000_000_000_000L,
            -10_000_000_000_000_000L, -100_000_000_000_000_000L, -1_000_000_000_000_000_000L
    };
    private static final byte[] HEX_DIGITS = "0123456789ABCDEF".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NAN_BYTES = "\"NaN\"".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NEGATIVE_INFINITY_BYTES = "\"-Infinity\"".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] POSITIVE_INFINITY_BYTES = "\"Infinity\"".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] INDENT = new byte[STACK_SIZE * INDENT_SIZE];

    static {
        try {
            BUFFER_HANDLE = MethodHandles.lookup().findVarHandle(JsonGeneratorOutputStream.class, "buffer", byte[].class);
        } catch (ReflectiveOperationException e) {
            throw new ExceptionInInitializerError(e);
        }
        Arrays.fill(INDENT, (byte) ' ');
    }

    private final OutputStream outputStream;
    private final boolean cacheBuffers;
    private byte[] buffer;
    private StringBuilder numberBuffer;
    private int bufferCacheSlot = -1;
    private int index = 0;
    private boolean closed;

    JsonGeneratorOutputStream(OutputStream outputStream, boolean prettyPrint) {
        super(prettyPrint);
        this.outputStream = outputStream;
        cacheBuffers = outputStream instanceof JsonGenerator.BufferSink
                || (outputStream != null && outputStream.getClass() == ByteArrayOutputStream.class);
        buffer = new byte[cacheBuffers ? INITIAL_BUFFER_SIZE : MIN_CACHED_BUFFER_SIZE];
    }

    @Override
    protected void ensureCapacity(int extra) {
        if (index + extra <= buffer.length) {
            return;
        }
        if (closed) {
            throw new IllegalStateException("JSON generator is closed");
        }
        if (extra <= MAX_BUFFER_SIZE && buffer.length < MAX_BUFFER_SIZE) {
            growBuffer(Math.min(MAX_BUFFER_SIZE, index + extra));
            if (index + extra <= buffer.length) {
                return;
            }
        }
        writeBuffer();
        if (extra > buffer.length) {
            growBuffer(extra);
        }
    }

    @Override
    protected void writeNewLineIndent(int indentLevel) {
        int indentLength = indentLevel * INDENT_SIZE;
        ensureCapacity(indentLength + 1);
        buffer[index++] = (byte) '\n';
        System.arraycopy(INDENT, 0, buffer, index, indentLength);
        index += indentLength;
    }

    @Override
    protected void writeString(String value) {
        int length = value.length();
        boolean fits = length <= buffer.length - index - 2;
        if (!fits && cacheBuffers && buffer.length < MIN_CACHED_BUFFER_SIZE && length <= MAX_BUFFER_SIZE - 2) {
            ensureCapacity(length + 2);
            fits = true;
        }
        byte[] target = buffer;
        int position = index;
        if (fits) {
            target[position++] = Bytes.DOUBLE_QUOTE_BYTE;
            int i = 0;
            for (; i <= length - 4; i += 4) {
                int c0 = value.charAt(i);
                int c1 = value.charAt(i + 1);
                int c2 = value.charAt(i + 2);
                int c3 = value.charAt(i + 3);
                if ((c0 | c1 | c2 | c3) >= 0x80) {
                    break;
                }
                int word = c0 | (c1 << 8) | (c2 << 16) | (c3 << 24);
                if (!isAsciiPlainWord(word)) {
                    break;
                }
                INT_VIEW.set(target, position, word);
                position += 4;
            }
            for (; i < length; i++) {
                char c = value.charAt(i);
                if (!isAsciiPlain(c)) {
                    index = position;
                    writeStringRemainder(value, i);
                    return;
                }
                target[position++] = (byte) c;
            }
            target[position++] = Bytes.DOUBLE_QUOTE_BYTE;
            index = position;
            return;
        }
        ensureCapacity(1);
        buffer[index++] = Bytes.DOUBLE_QUOTE_BYTE;
        writeStringRemainder(value, 0);
    }

    @Override
    void writeKeyPrefix(JsonKey key, boolean leadingComma, boolean prettyPrint) {
        byte[] prefix = key.prefixUtf8();
        int start = leadingComma ? 0 : 1;
        int length = prefix.length - start - (prettyPrint ? 0 : 1);
        if (length <= MAX_BUFFER_SIZE) {
            ensureCapacity(length);
            System.arraycopy(prefix, start, buffer, index, length);
            index += length;
        } else {
            super.writeKeyPrefix(key, leadingComma, prettyPrint);
        }
    }

    @Override
    protected void writeKeyName(JsonKey value) {
        writeBytes(value.quotedUtf8());
    }

    @Override
    protected void writeChar(char value) {
        ensureCapacity(1);
        buffer[index++] = Bytes.DOUBLE_QUOTE_BYTE;
        encodeChar(value);
        ensureCapacity(1);
        buffer[index++] = Bytes.DOUBLE_QUOTE_BYTE;
    }

    @Override
    protected void writeByteExact(byte value) {
        ensureCapacity(1);
        buffer[index++] = value;
    }

    @Override
    protected void writeInt(int value) {
        boolean negative = value < 0;
        int remaining = negative ? value : -value;
        if (remaining == 0) {
            writeByteExact(Bytes.ZERO_DIGIT_BYTE);
            return;
        }
        // The complement is the magnitude minus one, including MIN_VALUE. Approximate log10(2) as 1233 / 4096,
        // then correct the decimal length against the next power of ten.
        int estimate = ((32 - Integer.numberOfLeadingZeros(~remaining)) * 1233) >>> 12;
        int length = estimate + (remaining <= NEGATIVE_POWERS_OF_TEN[estimate] ? 1 : 0) + (negative ? 1 : 0);
        ensureCapacity(length);
        int end = index + length;
        int position = end;
        byte[] target = buffer;
        while (remaining <= -100) {
            int quotient = remaining / 100;
            int pair = (quotient * 100 - remaining) << 1;
            target[--position] = DIGIT_PAIRS[pair + 1];
            target[--position] = DIGIT_PAIRS[pair];
            remaining = quotient;
        }
        int last = -remaining;
        if (last >= 10) {
            target[--position] = DIGIT_PAIRS[(last << 1) + 1];
            target[--position] = DIGIT_PAIRS[last << 1];
        } else {
            target[--position] = (byte) ('0' + last);
        }
        if (negative) {
            target[--position] = Bytes.MINUS_SIGN_BYTE;
        }
        index = end;
    }

    @Override
    protected void writeLong(long value) {
        boolean negative = value < 0;
        long remaining = negative ? value : -value;
        if (remaining == 0) {
            writeByteExact(Bytes.ZERO_DIGIT_BYTE);
            return;
        }
        // The complement is the magnitude minus one, including MIN_VALUE. Approximate log10(2) as 1233 / 4096,
        // then correct the decimal length against the next power of ten.
        int estimate = ((64 - Long.numberOfLeadingZeros(~remaining)) * 1233) >>> 12;
        int length = estimate + (remaining <= NEGATIVE_POWERS_OF_TEN[estimate] ? 1 : 0) + (negative ? 1 : 0);
        ensureCapacity(length);
        int end = index + length;
        int position = end;
        byte[] target = buffer;
        while (remaining <= -100) {
            long quotient = remaining / 100;
            int pair = (int) (quotient * 100 - remaining) << 1;
            target[--position] = DIGIT_PAIRS[pair + 1];
            target[--position] = DIGIT_PAIRS[pair];
            remaining = quotient;
        }
        int last = (int) -remaining;
        if (last >= 10) {
            target[--position] = DIGIT_PAIRS[(last << 1) + 1];
            target[--position] = DIGIT_PAIRS[last << 1];
        } else {
            target[--position] = (byte) ('0' + last);
        }
        if (negative) {
            target[--position] = Bytes.MINUS_SIGN_BYTE;
        }
        index = end;
    }

    @Override
    protected void writeFloat(float value) {
        if (!Float.isFinite(value)) {
            writeNonFinite(value);
            return;
        }
        int bits = Float.floatToRawIntBits(value);
        if (bits == 0) {
            ensureCapacity(3);
            buffer[index++] = (byte) '0';
            buffer[index++] = (byte) '.';
            buffer[index++] = (byte) '0';
            return;
        }
        if (bits == Integer.MIN_VALUE) {
            ensureCapacity(4);
            buffer[index++] = Bytes.MINUS_SIGN_BYTE;
            buffer[index++] = (byte) '0';
            buffer[index++] = (byte) '.';
            buffer[index++] = (byte) '0';
            return;
        }
        StringBuilder number = numberBuffer();
        number.append(value);
        writeNumber(number);
    }

    @Override
    protected void writeDouble(double value) {
        if (!Double.isFinite(value)) {
            writeNonFinite(value);
            return;
        }
        long bits = Double.doubleToRawLongBits(value);
        if (bits == 0L) {
            ensureCapacity(3);
            buffer[index++] = (byte) '0';
            buffer[index++] = (byte) '.';
            buffer[index++] = (byte) '0';
            return;
        }
        if (bits == Long.MIN_VALUE) {
            ensureCapacity(4);
            buffer[index++] = Bytes.MINUS_SIGN_BYTE;
            buffer[index++] = (byte) '0';
            buffer[index++] = (byte) '.';
            buffer[index++] = (byte) '0';
            return;
        }
        StringBuilder number = numberBuffer();
        number.append(value);
        writeNumber(number);
    }

    @Override
    protected void writeBigDecimal(BigDecimal value) {
        writeAscii(value.toString());
    }

    @Override
    protected void writeBigInteger(BigInteger value) {
        writeAscii(value.toString());
    }

    @Override
    protected void writeBoolean(boolean value) {
        if (value) {
            ensureCapacity(4);
            buffer[index++] = 't';
            buffer[index++] = 'r';
            buffer[index++] = 'u';
            buffer[index++] = 'e';
        } else {
            ensureCapacity(5);
            buffer[index++] = 'f';
            buffer[index++] = 'a';
            buffer[index++] = 'l';
            buffer[index++] = 's';
            buffer[index++] = 'e';
        }
    }

    @Override
    protected void writeBinaryArray(byte[] value) {
        ensureCapacity(1);
        buffer[index++] = Bytes.DOUBLE_QUOTE_BYTE;
        writeBuffer();
        byte[] data = Base64.getEncoder().encode(value);
        writeData(data, 0, data.length);
        buffer[index++] = Bytes.DOUBLE_QUOTE_BYTE;
    }

    @Override
    protected void writeNullValue() {
        ensureCapacity(4);
        buffer[index++] = 'n';
        buffer[index++] = 'u';
        buffer[index++] = 'l';
        buffer[index++] = 'l';
    }

    @Override
    public void close() {
        if (!closed) {
            closed = true;
            byte[] completed = buffer;
            if (cacheBuffers && completed.length >= MIN_CACHED_BUFFER_SIZE) {
                completed = (byte[]) BUFFER_HANDLE.getAndSet(this, CLOSED_BUFFER);
            } else {
                buffer = CLOSED_BUFFER;
            }
            if (completed.length == 0) {
                return;
            }
            int length = index;
            index = 0;
            try {
                outputStream.write(completed, 0, length);
                outputStream.flush();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            } finally {
                if (cacheBuffers && completed.length >= MIN_CACHED_BUFFER_SIZE && completed.length <= MAX_BUFFER_SIZE) {
                    // Only sinks that cannot retain or inspect the unused array range participate in this cache.
                    byte[] cached = BUFFER_CACHE.get(bufferCacheSlot);
                    if (cached == null || cached.length < completed.length) {
                        // Replacing an unleased entry may discard a buffer, but cannot affect an active generator.
                        BUFFER_CACHE.lazySet(bufferCacheSlot, completed);
                    }
                }
            }
        }
    }

    private static boolean isAsciiPlainWord(int word) {
        // All four bytes are ASCII. The common case is above quote and excludes backslash.
        int notBackslash = (word ^ 0xA3A3A3A3) + 0x01010101;
        if ((notBackslash & (word + 0x5D5D5D5D) & 0x80808080) == 0x80808080) {
            return true;
        }
        // Spaces and exclamation marks are also plain; reject controls and zero quote-XOR lanes.
        int quote = word ^ 0x22222222;
        return ((word - 0x20202020) & 0x80808080) == 0
                && ((quote - 0x01010101) & ~quote & 0x80808080) == 0
                && (notBackslash & 0x80808080) == 0x80808080;
    }

    private void writeBuffer() {
        if (closed) {
            throw new IllegalStateException("JSON generator is closed");
        }
        if (index == 0) {
            return;
        }
        writeData(buffer, 0, index);
        index = 0;
    }

    private void writeData(byte[] array, int start, int length) {
        try {
            outputStream.write(array, start, length);
        } catch (IOException e) {
            throw new JsonException("Stream write failed", e);
        }
    }

    private void writeNonFinite(double value) {
        if (Double.isNaN(value)) {
            writeBytes(NAN_BYTES);
        } else if (value < 0.0) {
            writeBytes(NEGATIVE_INFINITY_BYTES);
        } else {
            writeBytes(POSITIVE_INFINITY_BYTES);
        }
    }

    private StringBuilder numberBuffer() {
        StringBuilder result = numberBuffer;
        if (result == null) {
            result = new StringBuilder(32);
            numberBuffer = result;
        } else {
            result.setLength(0);
        }
        return result;
    }

    private void writeStringRemainder(String value, int start) {
        int asciiStart = start;
        int length = value.length();
        if (length - start >= MAX_BUFFER_SIZE) {
            reserveStringOutput(length - start);
        }
        for (int i = start; i < length; i++) {
            char c = value.charAt(i);
            if (isAsciiPlain(c)) {
                continue;
            }
            writeAscii(value, asciiStart, i);
            encodeChar(c);
            asciiStart = i + 1;
        }
        writeAscii(value, asciiStart, length);
        ensureCapacity(1);
        buffer[index++] = Bytes.DOUBLE_QUOTE_BYTE;
    }

    private void reserveStringOutput(int remaining) {
        if (outputStream instanceof JsonGenerator.CapacitySink sink) {
            long minimum = (long) index + remaining + 1;
            if (minimum <= Integer.MAX_VALUE) {
                sink.reserve((int) minimum);
            }
        }
    }

    private void writeNumber(StringBuilder value) {
        int length = value.length();
        ensureCapacity(length);
        byte[] target = buffer;
        int start = index;
        for (int i = 0; i < length; i++) {
            target[start + i] = (byte) value.charAt(i);
        }
        index = start + length;
    }

    private void growBuffer(int requiredCapacity) {
        if (closed) {
            throw new IllegalStateException("JSON generator is closed");
        }
        int newLength = Math.max(buffer.length, MIN_CACHED_BUFFER_SIZE);
        while (newLength < requiredCapacity) {
            newLength <<= 1;
        }
        byte[] replacement = null;
        if (cacheBuffers && newLength <= MAX_BUFFER_SIZE) {
            if (bufferCacheSlot == -1) {
                bufferCacheSlot = ((int) Thread.currentThread().threadId() & (BUFFER_CACHE_SLOTS - 1)) * BUFFER_CACHE_STRIDE;
            }
            replacement = BUFFER_CACHE.getAndSet(bufferCacheSlot, null);
        }
        if (replacement == null || replacement.length < newLength) {
            replacement = new byte[newLength];
        }
        System.arraycopy(buffer, 0, replacement, 0, index);
        buffer = replacement;
    }

    private void writeAscii(String value) {
        writeAscii(value, 0, value.length());
    }

    private void writeBytes(byte[] value) {
        int length = value.length;
        ensureCapacity(length);
        System.arraycopy(value, 0, buffer, index, length);
        index += length;
    }

    @SuppressWarnings("deprecation")
    private void writeAscii(String value, int start, int end) {
        int remaining = end - start;
        if (remaining >= MAX_BUFFER_SIZE && buffer.length < MAX_BUFFER_SIZE) {
            growBuffer(MAX_BUFFER_SIZE);
        }
        while (remaining > 0) {
            if (index >= buffer.length) {
                if (buffer.length < MIN_CACHED_BUFFER_SIZE) {
                    growBuffer(MIN_CACHED_BUFFER_SIZE);
                } else {
                    writeBuffer();
                }
            }
            int chunkLength = Math.min(remaining, buffer.length - index);
            value.getBytes(start, start + chunkLength, buffer, index);
            index += chunkLength;
            start += chunkLength;
            remaining -= chunkLength;
        }
    }

    private static boolean isAsciiPlain(char c) {
        return c >= 0x20 && c < 0x80 && c != '"' && c != '\\';
    }

    /**
     * Encodes a char into JSON string format, handling control characters, escapes, and UTF-8 encoding.
     * Follows JSON string encoding rules as per RFC 8259.
     */
    private void encodeChar(char c) {
        if (c < 0x20) {
            // Control characters (0x00-0x1F) must be escaped
            ensureCapacity(2); //There will be at least one more byte
            buffer[index++] = Bytes.BACKSLASH_BYTE;
            if (c == '\n') {
                buffer[index++] = (byte) 'n';
            } else if (c == '\r') {
                buffer[index++] = (byte) 'r';
            } else if (c == '\t') {
                buffer[index++] = (byte) 't';
            } else if (c == '\b') {
                buffer[index++] = (byte) 'b';
            } else if (c == '\f') {
                buffer[index++] = (byte) 'f';
            } else {
                // Other control chars use \\uXXXX format
                ensureCapacity(5);
                buffer[index++] = 'u';
                buffer[index++] = '0';
                buffer[index++] = '0';
                buffer[index++] = HEX_DIGITS[(c >> 4) & 0xF];
                buffer[index++] = HEX_DIGITS[c & 0xF];
            }
        } else if (c == '"' || c == '\\') {
            // JSON special characters must be escaped
            ensureCapacity(2);
            buffer[index++] = Bytes.BACKSLASH_BYTE;
            buffer[index++] = (byte) c;
        } else if (c < 0x80) {
            // ASCII character (0x20-0x7F): write as-is
            ensureCapacity(1);
            buffer[index++] = (byte) c;
        } else if (c < 0x800) {
            // 2-byte UTF-8 sequence: 110xxxxx 10yyyyyy
            ensureCapacity(2);
            buffer[index++] = (byte) (0b11000000 | (c >> 6));      // First byte: 110xxxxx
            buffer[index++] = (byte) (0b10000000 | (c & 0x3F));    // Second byte: 10yyyyyy
        } else if (Character.isHighSurrogate(c) || Character.isLowSurrogate(c)) {
            // Surrogates are written as \\uXXXX (JSON doesn't support UTF-16 surrogates directly)
            ensureCapacity(6);
            buffer[index++] = Bytes.BACKSLASH_BYTE;
            buffer[index++] = 'u';
            buffer[index++] = HEX_DIGITS[(c >> 12) & 0xF];  // High nibble of high byte
            buffer[index++] = HEX_DIGITS[(c >> 8) & 0xF];   // Low nibble of high byte
            buffer[index++] = HEX_DIGITS[(c >> 4) & 0xF];   // High nibble of low byte
            buffer[index++] = HEX_DIGITS[c & 0xF];          // Low nibble of low byte
        } else {
            // 3-byte UTF-8 sequence: 1110xxxx 10yyyyyy 10zzzzzz (for BMP characters)
            ensureCapacity(3);
            buffer[index++] = (byte) (0b11100000 | (c >> 12));         // First byte: 1110xxxx
            buffer[index++] = (byte) (0b10000000 | ((c >> 6) & 0x3F)); // Second byte: 10yyyyyy
            buffer[index++] = (byte) (0b10000000 | (c & 0x3F));        // Third byte: 10zzzzzz
        }
    }

}
