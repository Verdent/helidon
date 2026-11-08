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
import io.helidon.json.binding.Json;
import io.helidon.json.binding.JsonBinding;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;

class BinaryCollectionTest {
    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void serializesAndReadsBinaryArrays(BindingMethod method) {
        JsonBinding binding = JsonBinding.create();
        byte[][] value = {{1}, {2}, {}};
        String expected = "[\"AQ==\",\"Ag==\",\"\"]";
        assertThat(method.serialize(binding, value, byte[][].class), is(expected));
        assertThat(method.deserialize(binding, expected, byte[][].class), is(value));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void serializesAndReadsBinaryLists(BindingMethod method) {
        JsonBinding binding = JsonBinding.create();
        List<byte[]> value = List.of(new byte[] {1}, new byte[] {2}, new byte[0]);
        GenericType<List<byte[]>> type = new GenericType<>() { };
        String expected = "[\"AQ==\",\"Ag==\",\"\"]";
        assertThat(method.serialize(binding, value, type), is(expected));
        List<byte[]> actual = method.deserialize(binding, expected, type);
        assertThat(actual.toArray(byte[][]::new), is(value.toArray(byte[][]::new)));
    }

    @ParameterizedTest
    @EnumSource(BindingMethod.class)
    void preservesBinaryCollectionsInGeneratedEntities(BindingMethod method) {
        JsonBinding binding = JsonBinding.create();
        BinaryCollection value = new BinaryCollection(new byte[][] {{1}, {2}, {}});
        String expected = "{\"values\":[\"AQ==\",\"Ag==\",\"\"]}";
        assertThat(method.serialize(binding, value), is(expected));
        assertThat(method.deserialize(binding, expected, BinaryCollection.class).values(), is(value.values()));
    }

    @Json.Entity
    record BinaryCollection(byte[][] values) {
    }
}
