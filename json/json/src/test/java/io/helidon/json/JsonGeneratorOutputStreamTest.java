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
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.StringJoiner;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.sameInstance;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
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
    void preservesEveryCharacterAfterPlainPrefixes() {
        StringWriter expected = new StringWriter();
        ByteArrayOutputStream actual = new ByteArrayOutputStream();
        try (JsonGenerator writer = JsonGenerator.create(expected);
             JsonGenerator stream = JsonGenerator.create(actual)) {
            writer.writeArrayStart();
            stream.writeArrayStart();
            for (int c = Character.MIN_VALUE; c <= Character.MAX_VALUE; c++) {
                String value = "abcdefgh".substring(0, c & 7) + (char) c + "tail";
                writer.write(value);
                stream.write(value);
            }
            writer.writeArrayEnd();
            stream.writeArrayEnd();
        }
        assertThat(actual.toString(StandardCharsets.UTF_8), is(expected.toString()));
    }

    @Test
    void preservesAdjacentAsciiCharactersAtEveryWordPosition() {
        StringWriter expected = new StringWriter();
        ByteArrayOutputStream actual = new ByteArrayOutputStream();
        try (JsonGenerator writer = JsonGenerator.create(expected);
             JsonGenerator stream = JsonGenerator.create(actual)) {
            writer.writeArrayStart();
            stream.writeArrayStart();
            for (int first = 0; first < 128; first++) {
                for (int second = 0; second < 128; second++) {
                    for (int offset = 0; offset < 4; offset++) {
                        String value = "abcd".substring(0, offset) + (char) first + (char) second + "tail";
                        writer.write(value);
                        stream.write(value);
                    }
                }
            }
            writer.writeArrayEnd();
            stream.writeArrayEnd();
        }
        assertThat(actual.toString(StandardCharsets.UTF_8), is(expected.toString()));
    }

    @Test
    void preservesStringFallbackAtBufferBoundaries() {
        for (int padding = 220; padding <= 260; padding++) {
            for (String value : List.of("", "plain text", "plain\"escaped", "plain\\escaped", "plain\ncontrol",
                                        "plainéunicode", "plain\u0100unicode", "plain€unicode", "plain😀pair",
                                        "plain\uD800unpaired", "plain\uDC00unpaired", "x".repeat(254))) {
                StringWriter expected = new StringWriter();
                ByteArrayOutputStream actual = new ByteArrayOutputStream();
                try (JsonGenerator writer = JsonGenerator.create(expected);
                     JsonGenerator stream = JsonGenerator.create(actual)) {
                    writer.writeArrayStart().write("x".repeat(padding)).write(value).write("tail").writeArrayEnd();
                    stream.writeArrayStart().write("x".repeat(padding)).write(value).write("tail").writeArrayEnd();
                }
                assertThat("padding " + padding, actual.toString(StandardCharsets.UTF_8), is(expected.toString()));
            }
        }
    }

    @Test
    void keepsCachedBuffersAwayFromInspectingSinks() {
        ByteArrayOutputStream seed = new ByteArrayOutputStream();
        try (JsonGenerator generator = JsonGenerator.create(seed)) {
            generator.write("secret".repeat(100));
        }
        CapturingStream output = new CapturingStream();
        try (JsonGenerator generator = JsonGenerator.create(output)) {
            generator.write("visible".repeat(20));
        }
        assertThat(output.bytes.toString(StandardCharsets.UTF_8), is("\"" + "visible".repeat(20) + "\""));
        int length = output.bytes.size();
        assertThat(output.lastWriteBuffer.length, greaterThanOrEqualTo(length));
        assertThat(Arrays.copyOfRange(output.lastWriteBuffer, length, output.lastWriteBuffer.length),
                   is(new byte[output.lastWriteBuffer.length - length]));
    }

    @Test
    void doesNotRetainOversizedKeyBuffers() {
        ByteArrayOutputStream seed = new ByteArrayOutputStream();
        try (JsonGenerator generator = JsonGenerator.create(seed)) {
            generator.writeObjectStart().write(JsonKey.create("key".repeat(4096)), true).writeObjectEnd();
        }
        TrackingStream output = new TrackingStream();
        try (JsonGenerator generator = JsonGenerator.create(output)) {
            generator.write("visible".repeat(20));
        }
        assertThat(output.bytes.toString(StandardCharsets.UTF_8), is("\"" + "visible".repeat(20) + "\""));
        assertThat(output.maximumBufferSize, lessThanOrEqualTo(1024));
    }

    @Test
    void preventsRetainedWriteArgumentsFromObservingOtherGenerators() {
        RetainingStream first = new RetainingStream();
        try (JsonGenerator generator = JsonGenerator.create(first)) {
            generator.write("first".repeat(28));
        }
        byte[] snapshot = first.retained.clone();
        ByteArrayOutputStream second = new ByteArrayOutputStream();
        try (JsonGenerator generator = JsonGenerator.create(second)) {
            generator.write("second".repeat(40));
            assertThat(first.retained, is(snapshot));
        }
        assertThat(first.retained, is(snapshot));
        assertThat(second.toString(StandardCharsets.UTF_8), is("\"" + "second".repeat(40) + "\""));
    }

    @Test
    void doesNotAssumeByteArrayStreamSubclassesCopyTheirInput() {
        RetainingByteArrayStream first = new RetainingByteArrayStream();
        try (JsonGenerator generator = JsonGenerator.create(first)) {
            generator.write("first".repeat(28));
        }
        byte[] snapshot = first.retained.clone();
        ByteArrayOutputStream second = new ByteArrayOutputStream();
        try (JsonGenerator generator = JsonGenerator.create(second)) {
            generator.write("second".repeat(40));
            assertThat(first.retained, is(snapshot));
        }
        assertThat(first.retained, is(snapshot));
        assertThat(first.toString(StandardCharsets.UTF_8), is("\"" + "first".repeat(28) + "\""));
    }

    @Test
    void isolatesActiveGeneratorsAfterCloseFailuresAndLateWrites() {
        for (boolean failWrite : new boolean[] {false, true}) {
            TrackingStream failedOutput = new TrackingStream();
            JsonGenerator failed = JsonGenerator.create(failedOutput);
            failed.writeArrayStart().write("first".repeat(40));
            failedOutput.failWrite = failWrite;
            failedOutput.failFlush = !failWrite;
            UncheckedIOException exception = assertThrows(UncheckedIOException.class, failed::close);
            assertThat(exception.getCause(), sameInstance(failedOutput.failure));
            assertThat(failedOutput.closed, is(false));

            ByteArrayOutputStream secondOutput = new ByteArrayOutputStream();
            try (JsonGenerator second = JsonGenerator.create(secondOutput)) {
                second.writeArrayStart().write("second".repeat(40));
                assertThrows(IllegalStateException.class, () -> failed.write("late"));
                failed.close();
                ByteArrayOutputStream thirdOutput = new ByteArrayOutputStream();
                try (JsonGenerator third = JsonGenerator.create(thirdOutput)) {
                    third.write("third".repeat(40));
                }
                assertThat(thirdOutput.toString(StandardCharsets.UTF_8), is("\"" + "third".repeat(40) + "\""));
                second.write("tail").writeArrayEnd();
            }
            assertThat(secondOutput.toString(StandardCharsets.UTF_8), is("[\"" + "second".repeat(40) + "\",\"tail\"]"));
        }
    }

    @Test
    void isolatesConcurrentVirtualThreadGenerators() throws Exception {
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Void>> tasks = new ArrayList<>();
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            for (int i = 0; i < 128; i++) {
                int id = i;
                tasks.add(executor.submit(() -> {
                    start.await();
                    String value = "value-" + id + "-\\\"" + "abcdef".repeat(100) + "é😀";
                    GeneratorMethod.Target expected = GeneratorMethod.WRITER.createTarget();
                    try (JsonGenerator generator = expected.createGenerator()) {
                        generator.writeObjectStart().write("id", id).write("value", value).writeObjectEnd();
                    }
                    for (int iteration = 0; iteration < 16; iteration++) {
                        GeneratorMethod.Target actual = GeneratorMethod.OUTPUT_STREAM.createTarget();
                        try (JsonGenerator generator = actual.createGenerator()) {
                            generator.writeObjectStart().write("id", id).write("value", value).writeObjectEnd();
                        }
                        assertThat("worker " + id + " iteration " + iteration, actual.generatedJson(), is(expected.generatedJson()));
                    }
                    return null;
                }));
            }
            start.countDown();
            for (Future<Void> task : tasks) {
                task.get(10, TimeUnit.SECONDS);
            }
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

    private static final class CapturingStream extends OutputStream {
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private byte[] lastWriteBuffer;
        private int maximumBufferSize;

        @Override
        public void write(int value) {
            bytes.write(value);
        }

        @Override
        public void write(byte[] value, int offset, int length) {
            lastWriteBuffer = value.clone();
            maximumBufferSize = Math.max(maximumBufferSize, value.length);
            bytes.write(value, offset, length);
        }
    }

    private static final class RetainingStream extends OutputStream {
        private byte[] retained;

        @Override
        public void write(int value) {
            retained = new byte[] {(byte) value};
        }

        @Override
        public void write(byte[] value, int offset, int length) {
            retained = value;
        }
    }

    private static final class RetainingByteArrayStream extends ByteArrayOutputStream {
        private byte[] retained;

        @Override
        public void write(byte[] value, int offset, int length) {
            retained = value;
            super.write(value, offset, length);
        }
    }

    private static final class TrackingStream extends OutputStream implements JsonGenerator.BufferSink {
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private final IOException failure = new IOException("sink failure");
        private int flushes;
        private boolean closed;
        private boolean failWrite;
        private boolean failFlush;
        private int maximumBufferSize;

        @Override
        public void write(int value) throws IOException {
            write(new byte[] {(byte) value}, 0, 1);
        }

        @Override
        public void write(byte[] value, int offset, int length) throws IOException {
            maximumBufferSize = Math.max(maximumBufferSize, value.length);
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
