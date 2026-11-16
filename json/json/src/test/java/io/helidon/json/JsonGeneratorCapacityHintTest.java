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
import java.io.OutputStream;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.sameInstance;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertThrows;

class JsonGeneratorCapacityHintTest {
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void preservesLargeValuesAndPendingPrefixes(boolean pretty) {
        for (String text : List.of("x".repeat(4094), "é東京😀".repeat(1024), "x\n\t\"\\".repeat(1024))) {
            StringWriter expected = new StringWriter();
            try (JsonGenerator generator = JsonGenerator.create(expected, pretty)) {
                writeDocument(generator, text);
            }
            RecordingSink output = new RecordingSink();
            try (JsonGenerator generator = JsonGenerator.create(output, pretty)) {
                writeDocument(generator, text);
            }
            assertThat(output.bytes(), is(expected.toString().getBytes(StandardCharsets.UTF_8)));
            assertThat(output.hints, not(empty()));
            for (Hint hint : output.hints) {
                assertThat(hint.additional(), greaterThanOrEqualTo(0));
                assertThat(hint.additional(), lessThanOrEqualTo(output.output.size() - hint.written()));
            }
        }
    }

    @Test
    void propagatesReservationFailures() {
        IllegalStateException failure = new IllegalStateException("Cannot reserve output");
        RecordingSink output = new RecordingSink() {
            @Override
            public void reserve(int additionalBytes) {
                throw failure;
            }
        };
        try (JsonGenerator generator = JsonGenerator.create(output)) {
            assertThat(assertThrows(IllegalStateException.class, () -> generator.write("x".repeat(4096))),
                       sameInstance(failure));
        }
    }

    private static void writeDocument(JsonGenerator generator, String value) {
        generator.writeObjectStart()
                .write("prefix", "p".repeat(1536))
                .write(JsonKey.create("my-key-é😀"), value)
                .write("suffix", 1024)
                .writeKey("array")
                .writeArrayStart()
                .write(value)
                .writeNull()
                .writeArrayEnd()
                .writeObjectEnd();
    }

    private record Hint(int written, int additional) {
    }

    private static class RecordingSink extends OutputStream implements JsonGenerator.CapacitySink {
        private final ByteArrayOutputStream output = new ByteArrayOutputStream();
        private final List<Hint> hints = new ArrayList<>();

        @Override
        public void reserve(int additionalBytes) {
            hints.add(new Hint(output.size(), additionalBytes));
        }

        @Override
        public void write(int value) {
            output.write(value);
        }

        @Override
        public void write(byte[] value, int offset, int length) {
            output.write(value, offset, length);
        }

        private byte[] bytes() {
            return output.toByteArray();
        }
    }
}
