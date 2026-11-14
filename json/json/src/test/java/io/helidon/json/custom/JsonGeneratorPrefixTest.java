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

package io.helidon.json.custom;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.io.StringWriter;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

import io.helidon.json.JsonException;
import io.helidon.json.JsonGenerator;
import io.helidon.json.JsonGeneratorBase;
import io.helidon.json.JsonKey;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.sameInstance;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.lessThanOrEqualTo;
import static org.junit.jupiter.api.Assertions.assertThrows;

class JsonGeneratorPrefixTest {
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void composesPrecomputedAndOrdinaryKeysAcrossNestedValues(boolean pretty) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (JsonGenerator generator = JsonGenerator.create(output, pretty)) {
            writeMixedDocument(generator, true);
        }
        assertThat(output.toString(StandardCharsets.UTF_8),
                   is(writerOutput(pretty, generator -> writeMixedDocument(generator, false))));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void preservesEncodedPrefixBoundariesWithoutEnlargingStreamBuffers(boolean pretty) {
        for (boolean laterKey : new boolean[] {false, true}) {
            int separatorBytes = (pretty || laterKey) ? 2 : 1;
            for (int prefixLength : new int[] {1023, 1024, 1025}) {
                for (String suffix : new String[] {"", "é", "\"\n😀"}) {
                    int quotedSuffixLength = quotedUtf8Length(suffix);
                    String key = "a".repeat(prefixLength - separatorBytes - quotedSuffixLength) + suffix;
                    assertThat(quotedUtf8Length(key) + separatorBytes, is(prefixLength));
                    for (int padding : new int[] {0, 125, 255, 1017}) {
                        TrackingStream output = new TrackingStream();
                        try (JsonGenerator generator = JsonGenerator.create(output, pretty)) {
                            writeBoundaryDocument(generator, key, true, laterKey, padding);
                        }
                        String context = "prefix " + prefixLength + ", later " + laterKey + ", padding " + padding;
                        assertThat(context, output.bytes.toString(StandardCharsets.UTF_8),
                                   is(writerOutput(pretty,
                                                   generator -> writeBoundaryDocument(generator, key, false,
                                                                                      laterKey, padding))));
                        assertThat(context, output.maximumBufferSize, lessThanOrEqualTo(1024));
                    }
                }
            }
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void preservesKeyValidationPriorityAndSubsequentOutput(boolean pretty) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (JsonGenerator generator = JsonGenerator.create(output, pretty)) {
            JsonException outside = assertThrows(JsonException.class, () -> generator.writeKey((JsonKey) null));
            assertThat(outside.getMessage(), is("Key can be written only into the object"));
            generator.writeArrayStart();
            JsonException array = assertThrows(JsonException.class, () -> generator.writeKey((JsonKey) null));
            assertThat(array.getMessage(), is("Key can be written only into the object"));
            generator.writeObjectStart();
            JsonException missing = assertThrows(JsonException.class, () -> generator.writeKey((JsonKey) null));
            assertThat(missing.getMessage(), is("Key cannot be null"));
            generator.writeKey(JsonKey.create("held"));
            JsonException repeated = assertThrows(JsonException.class, () -> generator.writeKey((JsonKey) null));
            assertThat(repeated.getMessage(), is("Cannot write key twice"));
            generator.write(1).write("tail", 2).writeObjectEnd().writeArrayEnd();
        }
        assertThat(output.toString(StandardCharsets.UTF_8),
                   is(writerOutput(pretty,
                                   generator -> generator.writeArrayStart().writeObjectStart()
                                           .write("held", 1).write("tail", 2).writeObjectEnd().writeArrayEnd())));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void preservesProtectedCallbacksAndStateAfterCallbackFailures(boolean pretty) {
        List<String> first = pretty
                ? List.of("indent:1", "key:next", "control::", "byte: ")
                : List.of("key:next", "control::");
        List<String> later = pretty
                ? List.of("capacity:1", "control:,", "indent:1", "key:next", "control::", "byte: ")
                : List.of("capacity:1", "control:,", "key:next", "control::");
        JsonKey key = JsonKey.create("next");
        try (CallbackGenerator generator = new CallbackGenerator(pretty)) {
            generator.writeObjectStart();
            generator.events.clear();
            generator.writeKey(key);
            assertThat(generator.events, is(first));
            generator.writeNull();
            generator.events.clear();
            generator.writeKey(key);
            assertThat(generator.events, is(later));
            generator.writeNull().writeObjectEnd();
        }
        for (boolean firstKey : new boolean[] {false, true}) {
            List<String> expected = firstKey ? first : later;
            for (int failureIndex = 0; failureIndex < expected.size(); failureIndex++) {
                try (CallbackGenerator generator = new CallbackGenerator(pretty)) {
                    generator.writeObjectStart();
                    if (!firstKey) {
                        generator.write("seed", 0);
                    }
                    generator.events.clear();
                    generator.failEvent = expected.get(failureIndex);
                    IllegalStateException failure = assertThrows(IllegalStateException.class,
                                                                () -> generator.writeKey(key));
                    assertThat(failure, sameInstance(generator.failure));
                    assertThat(generator.events, is(expected.subList(0, failureIndex + 1)));
                    generator.failEvent = "";
                    generator.events.clear();
                    generator.writeKey(key);
                    assertThat(generator.events, is(later));
                    generator.events.clear();
                    generator.writeNull().writeObjectEnd();
                    assertThat(generator.events, is(pretty
                                                           ? List.of("null", "indent:0", "control:}")
                                                           : List.of("null", "control:}")));
                }
            }
        }
    }

    private static String writerOutput(boolean pretty, Consumer<JsonGenerator> write) {
        StringWriter output = new StringWriter();
        try (JsonGenerator generator = JsonGenerator.create(output, pretty)) {
            write.accept(generator);
        }
        return output.toString();
    }

    private static int quotedUtf8Length(String key) {
        return writerOutput(false, generator -> generator.write(key)).getBytes(StandardCharsets.UTF_8).length;
    }

    private static JsonGenerator writeKey(JsonGenerator generator, String key, boolean precomputed) {
        return precomputed ? generator.writeKey(JsonKey.create(key)) : generator.writeKey(key);
    }

    private static void writeMixedDocument(JsonGenerator generator, boolean precomputed) {
        generator.writeObjectStart();
        writeKey(generator, "", precomputed).write("a".repeat(64) + "\n");
        generator.writeKey("ordinary").writeArrayStart().writeObjectStart();
        writeKey(generator, "é😀\\\"\n", precomputed).write("b".repeat(64) + "é\uD800");
        generator.write("plain", 17);
        writeKey(generator, "tail", precomputed).writeNull();
        generator.writeObjectEnd().write("c".repeat(64)).writeArrayEnd();
        writeKey(generator, "after", precomputed).writeObjectStart().writeObjectEnd();
        generator.write("last", true).writeObjectEnd();
    }

    private static void writeBoundaryDocument(JsonGenerator generator, String key, boolean precomputed,
                                              boolean laterKey, int padding) {
        generator.writeArrayStart().write("p".repeat(padding)).writeObjectStart();
        if (laterKey) {
            generator.write("before", 1);
        }
        writeKey(generator, key, precomputed).write(2);
        generator.write("after", 3).writeObjectEnd().write("tail").writeArrayEnd();
    }

    private static final class TrackingStream extends OutputStream {
        private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        private int maximumBufferSize;

        @Override
        public void write(int value) {
            bytes.write(value);
        }

        @Override
        public void write(byte[] value, int offset, int length) {
            maximumBufferSize = Math.max(maximumBufferSize, value.length);
            bytes.write(value, offset, length);
        }
    }

    // Deliberately outside io.helidon.json: only the maintained protected extension hooks are visible.
    private static final class CallbackGenerator extends JsonGeneratorBase {
        private final List<String> events = new ArrayList<>();
        private final IllegalStateException failure = new IllegalStateException("callback failure");
        private String failEvent = "";

        private CallbackGenerator(boolean prettyPrint) {
            super(prettyPrint);
        }

        @Override
        protected void ensureCapacity(int extra) {
            record("capacity:" + extra);
        }

        @Override
        protected void writeControlByte(byte value) {
            record("control:" + (char) value);
        }

        @Override
        protected void writeKeyName(JsonKey value) {
            record("key:" + value.value());
        }

        @Override
        protected void writeByteExact(byte value) {
            record("byte:" + (char) value);
        }

        @Override
        protected void writeNewLineIndent(int indentLevel) {
            record("indent:" + indentLevel);
        }

        @Override
        protected void writeInt(int value) {
            record("int:" + value);
        }

        @Override
        protected void writeLong(long value) {
            record("long:" + value);
        }

        @Override
        protected void writeFloat(float value) {
            record("float:" + value);
        }

        @Override
        protected void writeDouble(double value) {
            record("double:" + value);
        }

        @Override
        protected void writeBigDecimal(BigDecimal value) {
            record("decimal:" + value);
        }

        @Override
        protected void writeBigInteger(BigInteger value) {
            record("integer:" + value);
        }

        @Override
        protected void writeString(String value) {
            record("string:" + value);
        }

        @Override
        protected void writeChar(char value) {
            record("char:" + value);
        }

        @Override
        protected void writeBoolean(boolean value) {
            record("boolean:" + value);
        }

        @Override
        protected void writeBinaryArray(byte[] value) {
            record("binary:" + value.length);
        }

        @Override
        protected void writeNullValue() {
            record("null");
        }

        @Override
        public void close() {
        }

        private void record(String event) {
            events.add(event);
            if (event.equals(failEvent)) {
                throw failure;
            }
        }
    }
}
