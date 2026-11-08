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

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.StringWriter;
import java.io.UncheckedIOException;
import java.io.Writer;

import org.junit.jupiter.api.Test;

import static org.hamcrest.CoreMatchers.containsString;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.sameInstance;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class JsonGeneratorWriterTest {
    @Test
    void matchesByteGeneratorForEveryUtf16CodeUnit() {
        for (int first = 0; first <= Character.MAX_VALUE; first += 256) {
            char[] chars = new char[256];
            for (int index = 0; index < chars.length; index++) {
                chars[index] = (char) (first + index);
            }
            String value = new String(chars);
            assertThat("UTF-16 block " + first, generated(GeneratorMethod.WRITER, value, false),
                       is(generated(GeneratorMethod.OUTPUT_STREAM, value, false)));
        }
    }

    @Test
    void preservesEscapesAroundPlainRunsAndStructure() {
        for (int length : new int[] {0, 1, 15, 16, 31, 32, 63, 64, 127, 128, 1023, 1024, 4096}) {
            for (String separator : new String[] {"\n", "\"", "\\", "😀", "\uD800", "\uDC00", "\u0000", "é"}) {
                String value = "a".repeat(length) + separator + "tail";
                for (boolean pretty : new boolean[] {false, true}) {
                    assertThat(generated(GeneratorMethod.WRITER, value, pretty),
                               is(generated(GeneratorMethod.OUTPUT_STREAM, value, pretty)));
                }
            }
        }
    }

    @Test
    void supportsBufferedAndBasicWriterImplementations() throws IOException {
        String value = "plain".repeat(250) + "\n😀tail";
        String expected = generated(GeneratorMethod.OUTPUT_STREAM, value, false);
        StringWriter target = new StringWriter();
        try (BufferedWriter writer = new BufferedWriter(target, 7)) {
            try (JsonGenerator generator = JsonGenerator.create(writer)) {
                writeArray(generator, value);
            }
            writer.flush();
            assertThat(target.toString(), is(expected));
        }
        TrackingWriter writer = new TrackingWriter();
        try (JsonGenerator generator = JsonGenerator.create(writer)) {
            writeArray(generator, value);
        }
        assertThat(writer.text.toString(), is(expected));
    }

    @Test
    void leavesWriterOwnershipAndImmediateOutputWithCaller() {
        TrackingWriter writer = new TrackingWriter();
        JsonGenerator generator = JsonGenerator.create(writer);
        generator.write("plain value");
        assertThat(writer.text.toString(), is("\"plain value\""));
        generator.close();
        assertThat(writer.flushed, is(false));
        assertThat(writer.closed, is(false));
    }

    @Test
    void preservesWriteFailureCauseAndOwnership() {
        IOException failure = new IOException("sink failure");
        TrackingWriter writer = new FailingWriter(failure);
        JsonGenerator generator = JsonGenerator.create(writer);
        UncheckedIOException exception = assertThrows(UncheckedIOException.class, () -> generator.write("plain value"));
        assertThat(exception.getCause(), sameInstance(failure));
        assertThat(exception.getMessage(), containsString("Failed to write String value"));
        generator.close();
        assertThat(writer.flushed, is(false));
        assertThat(writer.closed, is(false));
    }

    private static String generated(GeneratorMethod method, String value, boolean pretty) {
        GeneratorMethod.Target target = method.createTarget();
        try (JsonGenerator generator = pretty ? target.createPrettyGenerator() : target.createGenerator()) {
            writeArray(generator, value);
        }
        return target.generatedJson();
    }

    private static void writeArray(JsonGenerator generator, String value) {
        generator.writeArrayStart();
        generator.write(value);
        generator.write("next");
        generator.writeArrayEnd();
    }

    private static class TrackingWriter extends Writer {
        private final StringBuilder text = new StringBuilder();
        private boolean flushed;
        private boolean closed;

        @Override
        public void write(char[] chars, int offset, int length) throws IOException {
            text.append(chars, offset, length);
        }

        @Override
        public void flush() {
            flushed = true;
        }

        @Override
        public void close() {
            closed = true;
        }
    }

    private static final class FailingWriter extends TrackingWriter {
        private final IOException failure;
        private int written;

        private FailingWriter(IOException failure) {
            this.failure = failure;
        }

        @Override
        public void write(char[] chars, int offset, int length) throws IOException {
            if (written + length > 1) {
                throw failure;
            }
            written += length;
            super.write(chars, offset, length);
        }
    }
}
