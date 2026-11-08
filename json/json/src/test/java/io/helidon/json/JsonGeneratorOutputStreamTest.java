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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.StringJoiner;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.sameInstance;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class JsonGeneratorOutputStreamTest {
    @ParameterizedTest
    @EnumSource(GeneratorMethod.class)
    void writesIntegralExtremesAndDecimalTransitions(GeneratorMethod method) {
        List<Long> values = new ArrayList<>(List.of(0L, Long.MIN_VALUE, Long.MAX_VALUE,
                                                  (long) Integer.MIN_VALUE, (long) Integer.MAX_VALUE));
        long power = 1;
        for (int exponent = 0; exponent < 19; exponent++) {
            for (long offset = -1; offset <= 1; offset++) {
                values.add(power + offset);
                values.add(-power - offset);
            }
            power *= 10;
        }
        for (int exponent = 0; exponent < 63; exponent++) {
            long boundary = 1L << exponent;
            values.add(boundary - 1);
            values.add(boundary);
            values.add(boundary + 1);
            values.add(-boundary - 1);
            values.add(-boundary);
            values.add(-boundary + 1);
        }
        assertIntegralOutput(method, values);
    }

    @ParameterizedTest
    @EnumSource(GeneratorMethod.class)
    void matchesJdkFormattingAcrossIntegralRanges(GeneratorMethod method) {
        Random random = new Random(271828);
        List<Long> values = new ArrayList<>();
        for (int i = 0; i < 10_000; i++) {
            values.add(random.nextLong());
            values.add((long) random.nextInt());
        }
        assertIntegralOutput(method, values);
    }

    @Test
    void preservesValuesAcrossEveryBufferAlignment() {
        for (int length = 0; length <= 1050; length++) {
            String padding = "x".repeat(length);
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            try (JsonGenerator generator = JsonGenerator.create(output)) {
                generator.writeArrayStart()
                        .write(padding)
                        .write(Integer.MIN_VALUE)
                        .write(Long.MIN_VALUE)
                        .write(0)
                        .write(99L)
                        .write("é\u0000😀\n\\\"")
                        .write(true)
                        .writeNull()
                        .writeArrayEnd();
            }
            assertThat("padding length " + length, output.toString(StandardCharsets.UTF_8),
                       is("[\"" + padding + "\",-2147483648,-9223372036854775808,0,99,"
                                  + "\"é\\u0000\\uD83D\\uDE00\\n\\\\\\\"\",true,null]"));
        }
    }

    @Test
    void flushesOnceWithoutClosingCallerStream() throws IOException {
        TrackingStream output = new TrackingStream();
        JsonGenerator generator = JsonGenerator.create(output);
        generator.write("x".repeat(254));
        generator.close();
        generator.close();
        assertThat(output.bytes.toString(StandardCharsets.UTF_8), is("\"" + "x".repeat(254) + "\""));
        assertThat(output.flushes, is(1));
        assertThat(output.closed, is(false));
        output.write('!');
        assertThat(output.bytes.size(), is(257));
    }

    @Test
    void preservesBufferWriteFailureCause() {
        TrackingStream output = new TrackingStream();
        output.failWrite = true;
        try (JsonGenerator generator = JsonGenerator.create(output)) {
            JsonException exception = assertThrows(JsonException.class, () -> generator.write("x".repeat(2048)));
            assertThat(exception.getCause(), sameInstance(output.failure));
            assertThat(output.closed, is(false));
        }
    }

    @Test
    void preservesFinalWriteAndFlushFailureCauses() {
        for (boolean failWrite : new boolean[] {false, true}) {
            TrackingStream output = new TrackingStream();
            JsonGenerator generator = JsonGenerator.create(output);
            generator.write(Long.MIN_VALUE);
            output.failWrite = failWrite;
            output.failFlush = !failWrite;
            UncheckedIOException exception = assertThrows(UncheckedIOException.class, generator::close);
            assertThat(exception.getCause(), sameInstance(output.failure));
            assertThat(output.closed, is(false));
            generator.close();
        }
    }

    private static void assertIntegralOutput(GeneratorMethod method, List<Long> values) {
        GeneratorMethod.Target target = method.createTarget();
        StringJoiner expected = new StringJoiner(",", "[", "]");
        try (JsonGenerator generator = target.createGenerator()) {
            generator.writeArrayStart();
            for (long value : values) {
                generator.write(value);
                expected.add(Long.toString(value));
                if (value >= Integer.MIN_VALUE && value <= Integer.MAX_VALUE) {
                    generator.write((int) value);
                    expected.add(Integer.toString((int) value));
                }
            }
            generator.writeArrayEnd();
        }
        assertThat(target.generatedJson(), is(expected.toString()));
    }

    private static final class TrackingStream extends OutputStream {
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private final IOException failure = new IOException("sink failure");
        private int flushes;
        private boolean closed;
        private boolean failWrite;
        private boolean failFlush;

        @Override
        public void write(int value) throws IOException {
            write(new byte[] {(byte) value}, 0, 1);
        }

        @Override
        public void write(byte[] value, int offset, int length) throws IOException {
            if (failWrite) {
                failWrite = false;
                throw failure;
            }
            bytes.write(value, offset, length);
        }

        @Override
        public void flush() throws IOException {
            flushes++;
            if (failFlush) {
                throw failure;
            }
        }

        @Override
        public void close() {
            closed = true;
        }
    }
}
