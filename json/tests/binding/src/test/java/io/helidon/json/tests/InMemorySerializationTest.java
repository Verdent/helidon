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

package io.helidon.json.tests;

import java.io.ByteArrayOutputStream;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.List;

import io.helidon.common.GenericType;
import io.helidon.json.JsonGenerator;
import io.helidon.json.binding.Json;
import io.helidon.json.binding.JsonBinding;
import io.helidon.json.binding.JsonSerializer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.sameInstance;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class InMemorySerializationTest {
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void matchesStreamAndWriterOutputForGeneratedEntities(boolean pretty) {
        JsonBinding binding = JsonBinding.builder().prettyPrint(pretty).build();
        for (String text : List.of("", "plain", "éř中文😀", "\n\t\u0000\\\"", "\uD800", "\uDC00", "long".repeat(4096))) {
            Message value = new Message(Long.MIN_VALUE, text,
                                        new double[] {-0.0, Double.MIN_VALUE, Double.MAX_VALUE, Double.NaN},
                                        List.of("first", "second"));
            assertOutputs(binding, value, Message.class);
        }
    }

    @Test
    void preservesStringAndBinaryOutputAcrossBufferSizes() {
        JsonBinding binding = JsonBinding.create();
        for (int size : new int[] {0, 1, 2, 3, 31, 32, 33, 63, 64, 127, 255, 256, 257, 511, 512, 1023, 1024, 4096}) {
            assertOutputs(binding, "x".repeat(size) + "€\n", String.class);
            byte[] binary = new byte[size];
            for (int i = 0; i < binary.length; i++) {
                binary[i] = (byte) i;
            }
            assertOutputs(binding, binary, byte[].class);
        }
    }

    @Test
    void returnsIndependentByteArrays() {
        JsonBinding binding = JsonBinding.create();
        for (String value : new String[] {null, "", "short", "x".repeat(77), "x".repeat(4096)}) {
            byte[] expected = binding.serialize(value).getBytes(StandardCharsets.UTF_8);
            byte[] runtime = binding.serializeToBytes(value);
            byte[] typed = binding.serializeToBytes(value, String.class);
            byte[] generic = binding.serializeToBytes(value, GenericType.create(String.class));
            runtime[0] = '!';
            assertThat(typed, is(expected));
            typed[0] = '?';
            assertThat(generic, is(expected));
            generic[0] = '*';
            assertThat(binding.serializeToBytes(value), is(expected));
            assertThat(binding.serializeToBytes(value, String.class), is(expected));
            assertThat(binding.serializeToBytes(value, GenericType.create(String.class)), is(expected));
        }
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void preservesCustomSerializationAndRootNulls(BindingMethod method) {
        CountingSerializer serializer = new CountingSerializer();
        JsonBinding binding = JsonBinding.builder().addSerializer(serializer).build();
        assertThat(method.serialize(binding, new CustomValue("value")), is("\"value_custom\""));
        assertThat(method.serialize(binding, new CustomValue("value"), CustomValue.class), is("\"value_custom\""));
        assertThat(method.serialize(binding, new CustomValue("value"), GenericType.create(CustomValue.class)),
                   is("\"value_custom\""));
        assertThat(serializer.calls, is(3));
        assertThat(serializer.writeNulls, is(false));
        assertThat(method.serialize(binding, null), is("null"));
        assertThat(method.serialize(binding, null, Thread.class), is("null"));
        assertThat(method.serialize(binding, null, GenericType.create(Thread.class)), is("null"));
        assertThat(serializer.calls, is(3));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void usesExplicitGenericSerializer(BindingMethod method) {
        GenericType<List<String>> type = new GenericType<>() { };
        JsonBinding binding = JsonBinding.builder().addSerializer(new JsonSerializer<List<String>>() {
            @Override
            public GenericType<List<String>> type() {
                return type;
            }

            @Override
            public void serialize(JsonGenerator generator, List<String> instance, boolean writeNulls) {
                generator.write(String.join("/", instance));
            }
        }).build();
        assertThat(method.serialize(binding, List.of("first", "second"), type), is("\"first/second\""));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void preservesEmptyCustomOutput(BindingMethod method) {
        JsonBinding binding = JsonBinding.builder().addSerializer(new JsonSerializer<CustomValue>() {
            @Override
            public GenericType<CustomValue> type() {
                return GenericType.create(CustomValue.class);
            }

            @Override
            public void serialize(JsonGenerator generator, CustomValue instance, boolean writeNulls) {
            }
        }).build();
        assertThat(method.serialize(binding, new CustomValue("value")), is(""));
        assertThat(method.serialize(binding, new CustomValue("value"), CustomValue.class), is(""));
        assertThat(method.serialize(binding, new CustomValue("value"), GenericType.create(CustomValue.class)), is(""));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void preservesCustomSerializerFailure(BindingMethod method) {
        IllegalStateException failure = new IllegalStateException("custom serialization failed");
        JsonBinding binding = JsonBinding.builder().addSerializer(new JsonSerializer<CustomValue>() {
            @Override
            public GenericType<CustomValue> type() {
                return GenericType.create(CustomValue.class);
            }

            @Override
            public void serialize(JsonGenerator generator, CustomValue instance, boolean writeNulls) {
                generator.writeArrayStart().write(instance.value());
                throw failure;
            }
        }).build();
        assertThat(assertThrows(IllegalStateException.class, () -> method.serialize(binding, new CustomValue("value"))),
                   sameInstance(failure));
        assertThat(assertThrows(IllegalStateException.class,
                                () -> method.serialize(binding, new CustomValue("value"), CustomValue.class)),
                   sameInstance(failure));
        assertThat(assertThrows(IllegalStateException.class,
                                () -> method.serialize(binding, new CustomValue("value"), GenericType.create(CustomValue.class))),
                   sameInstance(failure));
    }

    private static <T> void assertOutputs(JsonBinding binding, T value, Class<T> type) {
        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        binding.serialize(stream, value, type);
        byte[] expectedBytes = stream.toByteArray();
        String expected = new String(expectedBytes, StandardCharsets.UTF_8);
        StringWriter writer = new StringWriter();
        binding.serialize(writer, value, type);
        assertThat(writer.toString(), is(expected));
        assertThat(binding.serialize(value), is(expected));
        assertThat(binding.serialize(value, type), is(expected));
        assertThat(binding.serialize(value, GenericType.create(type)), is(expected));
        assertThat(binding.serializeToBytes(value), is(expectedBytes));
        assertThat(binding.serializeToBytes(value, type), is(expectedBytes));
        assertThat(binding.serializeToBytes(value, GenericType.create(type)), is(expectedBytes));
    }

    @Json.Entity
    record Message(long id, String text, double[] numbers, List<String> items) {
    }

    private record CustomValue(String value) {
    }

    private static final class CountingSerializer implements JsonSerializer<CustomValue> {
        private int calls;
        private boolean writeNulls;

        @Override
        public GenericType<CustomValue> type() {
            return GenericType.create(CustomValue.class);
        }

        @Override
        public void serialize(JsonGenerator generator, CustomValue instance, boolean writeNulls) {
            calls++;
            this.writeNulls = writeNulls;
            generator.write(instance.value() + "_custom");
        }
    }
}
