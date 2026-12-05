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
import io.helidon.json.JsonException;
import io.helidon.json.JsonParser;
import io.helidon.json.binding.Json;
import io.helidon.json.binding.JsonBinding;
import io.helidon.json.binding.JsonDeserializer;
import io.helidon.testing.junit5.Testing;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.notNullValue;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

@Testing.Test
public class ArrayTest {

    private final JsonBinding jsonBinding;

    ArrayTest(JsonBinding jsonBinding) {
        this.jsonBinding = jsonBinding;
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void parameterizedArrayComponentsRetainTheirDeclaredTypes(BindingMethod method) {
        GenericType<List<Integer>[]> numbers = new GenericType<>() { };
        GenericType<List<String>[]> strings = new GenericType<>() { };
        String input = "[[\"42\"]]";

        List<Integer>[] integers = method.deserialize(jsonBinding, input, numbers);
        List<String>[] labels = method.deserialize(jsonBinding, input, strings);

        assertThat(integers.length, is(1));
        assertThat(integers[0], is(List.of(42)));
        assertThat(labels[0], is(List.of("42")));
        assertThat(method.serialize(jsonBinding, integers, numbers), is("[[42]]"));
        assertThat(method.serialize(jsonBinding, labels, strings), is(input));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void generatedReadersPreserveNestedParameterizedArrayComponents(BindingMethod method) {
        var holder = method.deserialize(jsonBinding, "{\"values\":[[[\"42\"]]]}", ParameterizedArrayHolder.class);

        assertThat(holder.values[0][0], is(List.of(42)));
        assertThat(method.serialize(jsonBinding, holder), is("{\"values\":[[[42]]]}"));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void singletonPrimitiveArraysKeepTheirValueAndOwnTheirStorage(BindingMethod method) {
        int[] first = method.deserialize(jsonBinding, "[7]", int[].class);
        first[0] = 9;
        assertThat(method.deserialize(jsonBinding, "[7]", int[].class), is(new int[] {7}));
        assertThat(method.deserialize(jsonBinding, "[null]", long[].class), is(new long[] {0}));
        assertThat(method.deserialize(jsonBinding, "[ -1.25 ]", double[].class), is(new double[] {-1.25}));
        assertThat(method.deserialize(jsonBinding, "[false]", boolean[].class), is(new boolean[] {false}));
        assertThat(method.deserialize(jsonBinding, "[\"x\"]", char[].class), is(new char[] {'x'}));
        assertThat(method.deserialize(jsonBinding, "[ -12 ]", short[].class), is(new short[] {-12}));
        assertThat(method.deserialize(jsonBinding, "[null]", float[].class), is(new float[] {0.0f}));
        assertThat(method.deserialize(jsonBinding, "[1, 2]", long[].class), is(new long[] {1, 2}));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void shortReferenceArraysHaveTheRequestedComponentType(BindingMethod method) {
        assertThat(method.deserialize(jsonBinding, "[]", String[].class), is(new String[0]));
        assertThat(method.deserialize(jsonBinding, "[null]", String[].class), is(new String[] {null}));
        assertThat(method.deserialize(jsonBinding, "[\"x\", null]", String[].class), is(new String[] {"x", null}));
        assertThat(method.deserialize(jsonBinding, "[[1], []]", Integer[][].class),
                   is(new Integer[][] {new Integer[] {1}, new Integer[0]}));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void testNumericObjectArrays(BindingMethod bindingMethod) {
        for (String number : new String[] {"0", "5", "-5", "15", "5.0", "0.0", "5e0"}) {
            Object[] result = bindingMethod.deserialize(jsonBinding, "[" + number + ",10,5]", Object[].class);
            assertThat(result, is(new Object[] {Double.valueOf(number), 10.0, 5.0}));
        }
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void testLargeExponentNumericArrays(BindingMethod bindingMethod) {
        for (String number : new String[] {"0e999", "0e1000", "0e1001", "0e10010", "0e2147483648",
                                           "0e-1001", "0e+1001", "0E1001", "-0e1001", "-0e-1001", "0.0e1001"}) {
            for (String suffix : new String[] {"]", ",5]", " ]"}) {
                String json = "[" + number + suffix;
                Double[] doubles = suffix.startsWith(",")
                        ? new Double[] {Double.valueOf(number), 5.0} : new Double[] {Double.valueOf(number)};
                Float[] floats = suffix.startsWith(",")
                        ? new Float[] {Float.valueOf(number), 5.0f} : new Float[] {Float.valueOf(number)};
                assertThat(bindingMethod.deserialize(jsonBinding, json, Object[].class), is(doubles));
                assertThat(bindingMethod.deserialize(jsonBinding, json, Double[].class), is(doubles));
                assertThat(bindingMethod.deserialize(jsonBinding, json, Float[].class), is(floats));
            }
        }
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void testNumericArrayAfterBufferedExponent(BindingMethod bindingMethod) {
        String json = " ".repeat(505) + "[0e1001," + " ".repeat(504) + "7]";
        assertThat(bindingMethod.deserialize(jsonBinding, json, Object[].class), is(new Object[] {0.0, 7.0}));
        assertThat(bindingMethod.deserialize(jsonBinding, json, Double[].class), is(new Double[] {0.0, 7.0}));
        assertThat(bindingMethod.deserialize(jsonBinding, json, Float[].class), is(new Float[] {0.0f, 7.0f}));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    public void testOneDimensionPrimitiveArrayParameterized(BindingMethod bindingMethod) {
        int[] expectedArray = {1, 2, 3};
        OneDimensionPrimitiveArray recordWithArray = new OneDimensionPrimitiveArray(expectedArray);
        String serializedJson = bindingMethod.serialize(jsonBinding, recordWithArray);
        assertThat(serializedJson, is("{\"intArray\":[1,2,3]}"));

        OneDimensionPrimitiveArray deserialized = bindingMethod.deserialize(jsonBinding,
                                                                            serializedJson,
                                                                            OneDimensionPrimitiveArray.class);
        assertThat(deserialized, notNullValue());
        assertThat(deserialized.intArray(), is(expectedArray));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    public void testTwoDimensionPrimitiveArrayParameterized(BindingMethod bindingMethod) {
        int[][] expectedArray = {{1, 2, 3}, {4, 5}, {7}};
        TwoDimensionPrimitiveArray recordWithArray = new TwoDimensionPrimitiveArray(expectedArray);
        String serializedJson = bindingMethod.serialize(jsonBinding, recordWithArray);
        assertThat(serializedJson, is("{\"intArray\":[[1,2,3],[4,5],[7]]}"));

        TwoDimensionPrimitiveArray deserialized = bindingMethod.deserialize(jsonBinding,
                                                                            serializedJson,
                                                                            TwoDimensionPrimitiveArray.class);
        assertThat(deserialized, notNullValue());
        assertThat(deserialized.intArray(), is(expectedArray));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    public void testOneDimensionReferenceTypeArrayParameterized(BindingMethod bindingMethod) {
        String[] expectedArray = {"Hi", "Hello"};
        OneDimensionReferenceTypeArray recordWithArray = new OneDimensionReferenceTypeArray(expectedArray);
        String serializedJson = bindingMethod.serialize(jsonBinding, recordWithArray);
        assertThat(serializedJson, is("{\"stringArray\":[\"Hi\",\"Hello\"]}"));

        OneDimensionReferenceTypeArray deserialized = bindingMethod.deserialize(jsonBinding,
                                                                                serializedJson,
                                                                                OneDimensionReferenceTypeArray.class);
        assertThat(deserialized, notNullValue());
        assertThat(deserialized.stringArray(), is(expectedArray));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    public void testTwoDimensionReferenceTypeArrayParameterized(BindingMethod bindingMethod) {
        String[][] expectedArray = {{"Hi", "Hello"}, {"Test", "value", "is here"}};
        TwoDimensionReferenceTypeArray recordWithArray = new TwoDimensionReferenceTypeArray(expectedArray);
        String serializedJson = bindingMethod.serialize(jsonBinding, recordWithArray);
        assertThat(serializedJson, is("{\"stringArray\":[[\"Hi\",\"Hello\"],[\"Test\",\"value\",\"is here\"]]}"));

        TwoDimensionReferenceTypeArray deserialized = bindingMethod.deserialize(jsonBinding,
                                                                                serializedJson,
                                                                                TwoDimensionReferenceTypeArray.class);
        assertThat(deserialized, notNullValue());
        assertThat(deserialized.stringArray(), is(expectedArray));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    public void testCharArrayParameterized(BindingMethod bindingMethod) {
        char[] expectedArray = {'a', 'b', 'c'};
        String serializedJson = bindingMethod.serialize(jsonBinding, expectedArray);
        assertThat(serializedJson, is("[\"a\",\"b\",\"c\"]"));

        char[] deserialized = bindingMethod.deserialize(jsonBinding, serializedJson, char[].class);
        assertThat(deserialized, notNullValue());
        assertThat(deserialized, is(expectedArray));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    public void testLongArrayDeserializationParameterized(BindingMethod bindingMethod) {
        assertThat(bindingMethod.deserialize(jsonBinding, "[]", long[].class), is(new long[0]));
        assertThat(bindingMethod.deserialize(jsonBinding, "[1,2,3,4,5]", long[].class),
                   is(new long[] {1, 2, 3, 4, 5}));
        assertThat(bindingMethod.deserialize(jsonBinding,
                                             "[0,\"1\",null,-2,9223372036854775807,\"-9223372036854775808\"]",
                                             long[].class),
                   is(new long[] {0, 1, 0, -2, Long.MAX_VALUE, Long.MIN_VALUE}));
        assertThat(bindingMethod.deserialize(jsonBinding, "[1,2,3,4,5,6,7,8,9,10,11]", long[].class),
                   is(new long[] {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}));
        assertThrows(JsonException.class, () -> bindingMethod.deserialize(jsonBinding, "[nulk]", long[].class));
        assertThrows(JsonException.class, () -> bindingMethod.deserialize(jsonBinding, "[1 2]", long[].class));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void charArrayPreservesBuiltInAndCustomElementReads(BindingMethod method) {
        JsonBinding custom = JsonBinding.builder().addDeserializer(new JsonDeserializer<Character>() {
            @Override
            public Character deserialize(JsonParser parser) {
                return Character.toUpperCase(parser.readChar());
            }

            @Override
            public Character deserializeNull() {
                return '?';
            }

            @Override
            public GenericType<Character> type() {
                return GenericType.create(char.class);
            }
        }).build();
        String input = "[\"a\", null, \"é\", \"\\u017e\", \"b\", \"c\"]";
        assertThat(method.deserialize(jsonBinding, input, char[].class), is(new char[] {'a', 0, 'é', 'ž', 'b', 'c'}));
        assertThat(method.deserialize(custom, input, char[].class), is(new char[] {'A', '?', 'É', 'Ž', 'B', 'C'}));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    public void testLongArrayCustomDeserializerParameterized(BindingMethod bindingMethod) {
        JsonBinding customBinding = JsonBinding.builder()
                .addDeserializer(new CustomLongDeserializer())
                .build();

        long[] deserialized = bindingMethod.deserialize(customBinding, "[1,null,2,3,4,5,6]", long[].class);
        assertThat(deserialized, is(new long[] {101, -1, 102, 103, 104, 105, 106}));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void doubleArrayUsesConfiguredElementReader(BindingMethod method) {
        JsonBinding custom = JsonBinding.builder().addDeserializer(new JsonDeserializer<Double>() {
            @Override
            public Double deserialize(JsonParser parser) {
                return parser.readDouble() + 10;
            }

            @Override
            public Double deserializeNull() {
                return -5.0;
            }

            @Override
            public GenericType<Double> type() {
                return GenericType.create(double.class);
            }
        }).build();
        assertThat(method.deserialize(custom, "[0.25, null, 2,3,4,5]", double[].class),
                   is(new double[] {10.25, -5, 12, 13, 14, 15}));
        assertThat(method.deserialize(jsonBinding, "[\"-0.0\", null, 3.6942359028455404, \"1.25e2\", 4,5]", double[].class),
                   is(new double[] {-0.0, 0, Double.parseDouble("3.6942359028455404"), 125, 4, 5}));
        assertThrows(JsonException.class, () -> method.deserialize(jsonBinding, "[\"1.2x\"]", double[].class));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void intArrayUsesConfiguredElementReader(BindingMethod method) {
        JsonBinding custom = JsonBinding.builder().addDeserializer(new JsonDeserializer<Integer>() {
            @Override
            public Integer deserialize(JsonParser parser) {
                return parser.readInt() + 10;
            }

            @Override
            public Integer deserializeNull() {
                return -5;
            }

            @Override
            public GenericType<Integer> type() {
                return GenericType.create(int.class);
            }
        }).build();
        assertThat(method.deserialize(custom, "[1, null, 2,3,4,5]", int[].class), is(new int[] {11, -5, 12, 13, 14, 15}));
        assertThat(method.deserialize(jsonBinding, "[\"-2147483648\", null, 2147483647]", int[].class),
                   is(new int[] {Integer.MIN_VALUE, 0, Integer.MAX_VALUE}));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void floatArrayUsesConfiguredElementReader(BindingMethod method) {
        JsonBinding custom = JsonBinding.builder().addDeserializer(new JsonDeserializer<Float>() {
            @Override
            public Float deserialize(JsonParser parser) {
                return parser.readFloat() + 10;
            }

            @Override
            public Float deserializeNull() {
                return -5.0F;
            }

            @Override
            public GenericType<Float> type() {
                return GenericType.create(float.class);
            }
        }).build();
        assertThat(method.deserialize(custom, "[1, null, 2,3,4,5]", float[].class), is(new float[] {11, -5, 12, 13, 14, 15}));
        assertThat(method.deserialize(jsonBinding, "[\"-0.25\", null, 1.25]", float[].class),
                   is(new float[] {-0.25F, 0, 1.25F}));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void shortArrayUsesConfiguredElementReader(BindingMethod method) {
        JsonBinding custom = JsonBinding.builder().addDeserializer(new JsonDeserializer<Short>() {
            @Override
            public Short deserialize(JsonParser parser) {
                return (short) (parser.readShort() + 10);
            }

            @Override
            public Short deserializeNull() {
                return (short) -5;
            }

            @Override
            public GenericType<Short> type() {
                return GenericType.create(short.class);
            }
        }).build();
        assertThat(method.deserialize(custom, "[1, null, 2,3,4,5]", short[].class), is(new short[] {11, -5, 12, 13, 14, 15}));
        assertThat(method.deserialize(jsonBinding, "[\"-32768\", null, 32767]", short[].class),
                   is(new short[] {Short.MIN_VALUE, 0, Short.MAX_VALUE}));
    }

    @Test
    void doubleArraySmile() {
        Double[] values = {-0.0, 3.25, null, Double.MIN_VALUE, Double.MAX_VALUE};
        byte[] binary = SmileBindingSupport.serializeSmile(jsonBinding, values);
        assertThat(SmileBindingSupport.deserializeSmile(jsonBinding, binary, double[].class),
                   is(new double[] {-0.0, 3.25, 0, Double.MIN_VALUE, Double.MAX_VALUE}));
    }

    @Test
    public void testLongArraySmile() {
        Long[] values = {Long.MIN_VALUE, -1L, 0L, null, 1L, Long.MAX_VALUE};
        byte[] smile = SmileBindingSupport.serializeSmile(jsonBinding, values);

        long[] deserialized = SmileBindingSupport.deserializeSmile(jsonBinding, smile, long[].class);
        assertThat(deserialized, is(new long[] {Long.MIN_VALUE, -1, 0, 0, 1, Long.MAX_VALUE}));
    }

    @Json.Entity
    record OneDimensionPrimitiveArray(int[] intArray) {
    }

    @Json.Entity
    record TwoDimensionPrimitiveArray(int[][] intArray) {
    }

    @Json.Entity
    record OneDimensionReferenceTypeArray(String[] stringArray) {
    }

    @Json.Entity
    record TwoDimensionReferenceTypeArray(String[][] stringArray) {
    }

    @Json.Entity
    static class ParameterizedArrayHolder {
        public List<Integer>[][] values;
    }

    private static final class CustomLongDeserializer implements JsonDeserializer<Long> {
        private static final GenericType<Long> TYPE = GenericType.create(long.class);

        @Override
        public Long deserialize(JsonParser parser) {
            return parser.readLong() + 100;
        }

        @Override
        public Long deserializeNull() {
            return -1L;
        }

        @Override
        public GenericType<Long> type() {
            return TYPE;
        }
    }
}
