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

package io.helidon.json.binding;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

import io.helidon.json.JsonGenerator;

/**
 * Collects one binding result. The caller discards this stream after obtaining the result,
 * so a completely filled buffer can become the returned byte array without copying.
 * Each instance belongs to one serialization operation and is not shared between threads.
 */
final class JsonByteArrayOutputStream extends OutputStream implements JsonGenerator.CapacitySink {
    private static final byte[] EMPTY_BYTES = new byte[0];

    private byte[] buffer = EMPTY_BYTES;
    private int count;

    @Override
    public void write(int value) {
        ensureCapacity(1);
        buffer[count++] = (byte) value;
    }

    @Override
    public void write(byte[] value, int offset, int length) {
        Objects.checkFromIndexSize(offset, length, value.length);
        ensureCapacity(length);
        System.arraycopy(value, offset, buffer, count, length);
        count += length;
    }

    @Override
    public void reserve(int additionalBytes) {
        if (additionalBytes < 0) {
            throw new IllegalArgumentException("Negative capacity hint");
        }
        int required = count + additionalBytes;
        if (required < 0) {
            throw new OutOfMemoryError("JSON output exceeds the maximum array size");
        }
        if (required > buffer.length) {
            int capacity = required <= (1 << 30)
                    ? 1 << (32 - Integer.numberOfLeadingZeros(required - 1))
                    : required;
            ensureCapacity(capacity - count);
        }
    }

    byte[] bytes() {
        return count != 0 && count == buffer.length ? buffer : Arrays.copyOf(buffer, count);
    }

    String string() {
        return new String(buffer, 0, count, StandardCharsets.UTF_8);
    }

    private void ensureCapacity(int extra) {
        int required = count + extra;
        if (required < 0) {
            throw new OutOfMemoryError("JSON output exceeds the maximum array size");
        }
        if (required > buffer.length) {
            buffer = Arrays.copyOf(buffer, Math.max(required, buffer.length << 1));
        }
    }
}
