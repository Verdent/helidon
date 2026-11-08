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

import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

import org.junit.jupiter.api.Test;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;

class JsonGeneratorBufferingTest {
    @Test
    void preservesLongAsciiRunsAroundEscapesAndUnicode() {
        for (int length : new int[] {1023, 1024, 1025, 4096, 65536}) {
            for (String prefix : List.of("", "\"\\\n", "é€😀")) {
                for (String suffix : List.of("\t\u0000", "\uD800", "\uDC00", "é€😀")) {
                    String value = prefix + "x".repeat(length) + suffix;
                    for (boolean pretty : new boolean[] {false, true}) {
                        assertThat("ASCII run length " + length,
                                   document(GeneratorMethod.OUTPUT_STREAM, value, pretty),
                                   is(document(GeneratorMethod.WRITER, value, pretty)));
                    }
                }
            }
        }
    }

    @Test
    void preservesLongValuesAfterLargePrecomputedKeys() {
        JsonKey key = JsonKey.create("k".repeat(8192) + "é\"");
        String value = "before\n" + "x".repeat(4096) + "😀after";
        GeneratorMethod.Target expected = GeneratorMethod.WRITER.createTarget();
        try (JsonGenerator generator = expected.createGenerator()) {
            generator.writeObjectStart().write(key, value).write("tail", 1).writeObjectEnd();
        }
        GeneratorMethod.Target actual = GeneratorMethod.OUTPUT_STREAM.createTarget();
        try (JsonGenerator generator = actual.createGenerator()) {
            generator.writeObjectStart().write(key, value).write("tail", 1).writeObjectEnd();
        }
        assertThat(actual.generatedJson(), is(expected.generatedJson()));
    }

    @Test
    void preservesWideNumericValues() {
        BigInteger integer = new BigInteger("9".repeat(4096));
        BigDecimal decimal = new BigDecimal(integer, 2048);
        GeneratorMethod.Target target = GeneratorMethod.OUTPUT_STREAM.createTarget();
        try (JsonGenerator generator = target.createGenerator()) {
            generator.writeArrayStart().write(integer).write(decimal).writeArrayEnd();
        }
        assertThat(target.generatedJson(), is("[" + integer + "," + decimal + "]"));
    }

    @Test
    void preservesBufferedStreamOutputAndOwnership() throws IOException {
        String value = "x".repeat(65536) + "\n😀";
        TrackingStream output = new TrackingStream();
        try (BufferedOutputStream buffered = new BufferedOutputStream(output, 2048)) {
            JsonGenerator generator = JsonGenerator.create(buffered);
            writeDocument(generator, value);
            generator.close();
            generator.close();
            assertThat(output.bytes.toString(StandardCharsets.UTF_8), is(document(GeneratorMethod.WRITER, value, false)));
            assertThat(output.flushes, is(1));
            assertThat(output.closed, is(false));
        }
    }

    @Test
    void leavesCompressionFinalizationWithCaller() throws IOException {
        String value = "x".repeat(65536) + "\n😀";
        TrackingStream output = new TrackingStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(output)) {
            try (JsonGenerator generator = JsonGenerator.create(gzip)) {
                writeDocument(generator, value);
            }
            assertThat(output.closed, is(false));
            gzip.finish();
            try (GZIPInputStream input = new GZIPInputStream(new ByteArrayInputStream(output.bytes.toByteArray()))) {
                assertThat(new String(input.readAllBytes(), StandardCharsets.UTF_8),
                           is(document(GeneratorMethod.WRITER, value, false)));
            }
        }
    }

    private static String document(GeneratorMethod method, String value, boolean pretty) {
        GeneratorMethod.Target target = method.createTarget();
        try (JsonGenerator generator = pretty ? target.createPrettyGenerator() : target.createGenerator()) {
            writeDocument(generator, value);
        }
        return target.generatedJson();
    }

    private static void writeDocument(JsonGenerator generator, String value) {
        generator.writeObjectStart()
                .write("lead", "before")
                .writeKey(JsonKey.create("text"))
                .write(value)
                .write("tail", 17)
                .writeObjectEnd();
    }

    private static final class TrackingStream extends OutputStream {
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private int flushes;
        private boolean closed;

        @Override
        public void write(int value) {
            bytes.write(value);
        }

        @Override
        public void write(byte[] value, int offset, int length) {
            bytes.write(value, offset, length);
        }

        @Override
        public void flush() {
            flushes++;
        }

        @Override
        public void close() {
            closed = true;
        }
    }
}
