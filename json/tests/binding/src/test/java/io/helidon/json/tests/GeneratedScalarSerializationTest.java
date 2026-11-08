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

import java.util.List;

import io.helidon.common.GenericType;
import io.helidon.json.JsonGenerator;
import io.helidon.json.binding.Json;
import io.helidon.json.binding.JsonBinding;
import io.helidon.json.binding.JsonBindingConfigurator;
import io.helidon.json.binding.JsonSerializer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.greaterThan;

class GeneratedScalarSerializationTest {
    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void preservesScalarValuesAndEscaping(BindingMethod method) {
        JsonBinding binding = JsonBinding.create();
        Scalars value = new Scalars(Integer.MIN_VALUE, Long.MAX_VALUE, true, "é😀\n\"\\", 1024);
        String json = "{\"count\":-2147483648,\"size\":9223372036854775807,\"enabled\":true,"
                + "\"text\":\"é\\uD83D\\uDE00\\n\\\"\\\\\",\"boxed\":1024}";
        assertThat(method.serialize(binding, value), is(json));
        assertThat(method.deserialize(binding, json, Scalars.class), is(value));
        value = new Scalars(Integer.MAX_VALUE, Long.MIN_VALUE, false, "", null);
        json = "{\"count\":2147483647,\"size\":-9223372036854775808,\"enabled\":false,\"text\":\"\"}";
        assertThat(method.serialize(binding, value), is(json));
        assertThat(method.deserialize(binding, json, Scalars.class), is(value));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void honorsConfiguredPrimitiveAndStringSerializers(BindingMethod method) {
        JsonBinding binding = JsonBinding.builder()
                .addSerializer(new TaggedSerializer<>(int.class, "int:"))
                .addSerializer(new TaggedSerializer<>(long.class, "long:"))
                .addSerializer(new TaggedSerializer<>(boolean.class, "boolean:"))
                .addSerializer(new TaggedSerializer<>(String.class, "string:"))
                .build();
        Scalars value = new Scalars(256, 1024, true, "value", 512);
        assertThat(method.serialize(binding, value),
                   is("{\"count\":\"int:256\",\"size\":\"long:1024\",\"enabled\":\"boolean:true\","
                              + "\"text\":\"string:value\",\"boxed\":512}"));
        assertThat(method.serialize(JsonBinding.create(), value),
                   is("{\"count\":256,\"size\":1024,\"enabled\":true,\"text\":\"value\",\"boxed\":512}"));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void honorsPropertySerializer(BindingMethod method) {
        JsonBinding binding = JsonBinding.create();
        assertThat(method.serialize(binding, new CustomField(5, 6)), is("{\"ordinary\":5,\"custom\":\"field:6\"}"));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void resolvesPrimitiveAndBoxedSerializersIndependently(BindingMethod method) {
        JsonBinding binding = JsonBinding.builder()
                .addSerializer(new TaggedSerializer<>(boolean.class, "primitive:"))
                .addSerializer(new TaggedSerializer<>(Boolean.class, "boxed:"))
                .addSerializer(new TaggedSerializer<>(long.class, "primitive:"))
                .addSerializer(new TaggedSerializer<>(Long.class, "boxed:"))
                .build();
        assertThat(method.serialize(binding, new MixedScalars(true, false, 256L, 512L)),
                   is("{\"boxedBoolean\":\"boxed:true\",\"primitiveBoolean\":\"primitive:false\","
                              + "\"boxedLong\":\"boxed:256\",\"primitiveLong\":\"primitive:512\"}"));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void cachesDirectCapabilityAndPreservesNullSerializer(BindingMethod method) {
        DirectStringSerializer serializer = new DirectStringSerializer();
        JsonBinding binding = JsonBinding.builder()
                .addSerializer(new GeneratedScalarSerializationTest_NullableStrings__GeneratedConverter())
                .addSerializer(serializer)
                .build();
        int configurationCalls = serializer.capabilityCalls;
        assertThat(configurationCalls, greaterThan(0));
        assertThat(serializer.unconfiguredCapabilityCalls, greaterThan(0));
        assertThat(method.serialize(binding, new NullableStrings("first", "second")),
                   is("{\"omitted\":\"first\",\"included\":\"second\"}"));
        assertThat(method.serialize(binding, new NullableStrings(null, null)), is("{\"included\":\"custom-null\"}"));
        assertThat(serializer.capabilityCalls, is(configurationCalls));
        assertThat(serializer.valueCalls, is(0));
        assertThat(serializer.nullCalls, is(1));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void keepsPrimitiveSerializerNamesSeparateFromPropertyNames(BindingMethod method) {
        JsonBinding binding = JsonBinding.create();
        assertThat(method.serialize(binding, new PrimitiveFirst(7, List.of("item"))),
                   is("{\"count\":7,\"primitiveInt\":[\"item\"]}"));
        assertThat(method.serialize(binding, new PropertyFirst(List.of("item"), 7)),
                   is("{\"primitiveInt\":[\"item\"],\"count\":7}"));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void keepsWriterInterfacesSeparateFromApplicationTypes(BindingMethod method) {
        JsonBinding binding = JsonBinding.create();
        IntFieldWriter item = new IntFieldWriter(7);
        assertThat(method.serialize(binding, item), is("{\"value\":7}"));
        WriterNames value = new WriterNames(5, item, List.of(item));
        String json = "{\"count\":5,\"item\":{\"value\":7},\"items\":[{\"value\":7}]}";
        assertThat(method.serialize(binding, value), is(json));
        assertThat(method.deserialize(binding, json, WriterNames.class), is(value));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void readsEachGetterOnce(BindingMethod method) {
        int[] reads = {0};
        assertThat(method.serialize(JsonBinding.create(), new ReadOnce(reads, "value")), is("{\"text\":\"value\"}"));
        assertThat(reads[0], is(1));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void configuresScalarFieldsInGenericConverters(BindingMethod method) {
        GenericType<Envelope<String>> type = new GenericType<>() { };
        Envelope<String> value = new Envelope<>(42, "text", "item");
        JsonBinding binding = JsonBinding.create();
        String json = "{\"count\":42,\"text\":\"text\",\"item\":\"item\"}";
        assertThat(method.serialize(binding, value, type), is(json));
        Envelope<String> decoded = method.deserialize(binding, json, type);
        assertThat(decoded.count, is(42));
        assertThat(decoded.text, is("text"));
        assertThat(decoded.item, is("item"));
        JsonBinding custom = JsonBinding.builder().addSerializer(new TaggedSerializer<>(String.class, "custom:")).build();
        assertThat(method.serialize(custom, value, type),
                   is("{\"count\":42,\"text\":\"custom:text\",\"item\":\"custom:item\"}"));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void matchesConfiguredSerializerPathWithPrettyPrinting(boolean pretty) {
        JsonBinding direct = JsonBinding.builder().prettyPrint(pretty).build();
        JsonBinding fallback = JsonBinding.builder().prettyPrint(pretty).addSerializer(new OrdinaryStringSerializer()).build();
        Scalars value = new Scalars(-1, Long.MIN_VALUE, false, "value\n😀", 256);
        for (BindingMethod method : BindingMethod.values()) {
            assertThat(method.serialize(direct, value), is(method.serialize(fallback, value)));
        }
    }

    @Test
    void preservesSmileAndCustomScalarOutput() {
        JsonBinding binding = JsonBinding.create();
        Scalars value = new Scalars(Integer.MIN_VALUE, Long.MAX_VALUE, true, "value", 1024);
        byte[] bytes = SmileBindingSupport.serializeSmile(binding, value);
        assertThat(SmileBindingSupport.deserializeSmile(binding, bytes, Scalars.class), is(value));
        JsonBinding custom = JsonBinding.builder().addSerializer(new TaggedSerializer<>(int.class, "custom:")).build();
        byte[] customBytes = SmileBindingSupport.serializeSmile(custom, new CustomField(5, 6));
        assertThat(SmileBindingSupport.deserializeSmile(binding, customBytes, StringFields.class),
                   is(new StringFields("custom:5", "field:6")));
    }

    private static class TaggedSerializer<T> implements JsonSerializer<T> {
        private final GenericType<T> type;
        private final String prefix;

        TaggedSerializer(Class<T> type, String prefix) {
            this.type = GenericType.create(type);
            this.prefix = prefix;
        }

        @Override
        public GenericType<T> type() {
            return type;
        }

        @Override
        public void serialize(JsonGenerator generator, T instance, boolean writeNulls) {
            generator.write(prefix + instance);
        }

        @Override
        public boolean isMapKeySerializer() {
            return true;
        }

        @Override
        public String serializeAsMapKey(T instance) {
            return prefix + instance;
        }
    }

    static class FieldIntegerSerializer extends TaggedSerializer<Integer> {
        FieldIntegerSerializer() {
            super(int.class, "field:");
        }
    }

    private static class OrdinaryStringSerializer implements JsonSerializer<String> {
        @Override
        public GenericType<String> type() {
            return GenericType.create(String.class);
        }

        @Override
        public void serialize(JsonGenerator generator, String instance, boolean writeNulls) {
            generator.write(instance);
        }

        @Override
        public boolean isMapKeySerializer() {
            return true;
        }

        @Override
        public String serializeAsMapKey(String instance) {
            return instance;
        }
    }

    private static class DirectStringSerializer extends OrdinaryStringSerializer {
        private int capabilityCalls;
        private int unconfiguredCapabilityCalls;
        private int valueCalls;
        private int nullCalls;
        private boolean configured;
        private String nullValue;

        @Override
        public void configure(JsonBindingConfigurator configurator) {
            nullValue = "custom-null";
            configured = true;
        }

        @Override
        public boolean directSerialization() {
            capabilityCalls++;
            if (!configured) {
                unconfiguredCapabilityCalls++;
            }
            return true;
        }

        @Override
        public void serialize(JsonGenerator generator, String instance, boolean writeNulls) {
            valueCalls++;
            generator.write(instance);
        }

        @Override
        public void serializeNull(JsonGenerator generator) {
            nullCalls++;
            generator.write(nullValue);
        }
    }

    @Json.Entity
    record Scalars(int count, long size, boolean enabled, String text, Integer boxed) {
    }

    @Json.Entity
    record MixedScalars(Boolean boxedBoolean, boolean primitiveBoolean, Long boxedLong, long primitiveLong) {
    }

    @Json.Entity
    record PrimitiveFirst(int count, List<String> primitiveInt) {
    }

    @Json.Entity
    record PropertyFirst(List<String> primitiveInt, int count) {
    }

    @Json.Entity
    record WriterNames(int count, IntFieldWriter item, List<IntFieldWriter> items) {
    }

    @Json.Entity
    record NullableStrings(String omitted, @Json.SerializeNulls String included) {
    }

    @Json.Entity
    record CustomField(int ordinary, @Json.Serializer(FieldIntegerSerializer.class) int custom) {
    }

    @Json.Entity
    record StringFields(String ordinary, String custom) {
    }

    @Json.Entity
    record ReadOnce(@Json.Ignore int[] reads, String text) {
        @Override
        public String text() {
            reads[0]++;
            return text;
        }
    }

    @Json.Entity
    static class Envelope<T> {
        int count;
        String text;
        T item;

        Envelope() {
        }

        Envelope(int count, String text, T item) {
            this.count = count;
            this.text = text;
            this.item = item;
        }
    }
}
