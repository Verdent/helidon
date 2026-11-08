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

import java.util.List;
import java.util.function.Consumer;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.hamcrest.CoreMatchers.containsString;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class JsonGeneratorBinaryTest {
    @ParameterizedTest
    @EnumSource(GeneratorMethod.class)
    void separatesBinaryValuesInMixedArrays(GeneratorMethod method) {
        GeneratorMethod.Target target = method.createTarget();
        try (JsonGenerator generator = target.createGenerator()) {
            writeMixedArray(generator);
        }
        assertThat(target.generatedJson(), is("[\"AQ==\",\"Ag==\",\"\",7,null,[\"Aw==\"],\"BA==\"]"));
    }

    @ParameterizedTest
    @EnumSource(GeneratorMethod.class)
    void prettyPrintsBinaryValuesInMixedArrays(GeneratorMethod method) {
        GeneratorMethod.Target target = method.createTarget();
        try (JsonGenerator generator = target.createPrettyGenerator()) {
            writeMixedArray(generator);
        }
        assertThat(target.generatedJson(), is("""
                [
                   "AQ==",
                   "Ag==",
                   "",
                   7,
                   null,
                   [
                      "Aw=="
                   ],
                   "BA=="
                ]"""));
    }

    @ParameterizedTest
    @EnumSource(GeneratorMethod.class)
    void preservesBinaryObjectFieldForms(GeneratorMethod method) {
        GeneratorMethod.Target target = method.createTarget();
        try (JsonGenerator generator = target.createGenerator()) {
            generator.writeObjectStart()
                    .write("before", 1)
                    .writeBinary("first", new byte[] {1})
                    .writeBinary(JsonKey.create("second"), new byte[0])
                    .writeKey("third")
                    .writeBinary(new byte[] {2})
                    .write("after", true)
                    .writeObjectEnd();
        }
        assertThat(target.generatedJson(),
                   is("{\"before\":1,\"first\":\"AQ==\",\"second\":\"\",\"third\":\"Ag==\",\"after\":true}"));
    }

    @ParameterizedTest
    @EnumSource(GeneratorMethod.class)
    void rejectsAnotherRootAfterBinary(GeneratorMethod method) {
        List<Consumer<JsonGenerator>> writes = List.of(generator -> generator.writeBinary(new byte[] {2}),
                                                      generator -> generator.write(1),
                                                      generator -> generator.write("value"),
                                                      JsonGenerator::writeNull,
                                                      JsonGenerator::writeArrayStart,
                                                      JsonGenerator::writeObjectStart);
        for (Consumer<JsonGenerator> write : writes) {
            GeneratorMethod.Target target = method.createTarget();
            try (JsonGenerator generator = target.createGenerator()) {
                generator.writeBinary(new byte[] {1});
                JsonException exception = assertThrows(JsonException.class, () -> write.accept(generator));
                assertThat(exception.getMessage(), containsString("Multiple values"));
            }
            assertThat(target.generatedJson(), is("\"AQ==\""));
        }
    }

    @ParameterizedTest
    @EnumSource(GeneratorMethod.class)
    void rejectsBinaryAfterAnotherRoot(GeneratorMethod method) {
        GeneratorMethod.Target target = method.createTarget();
        try (JsonGenerator generator = target.createGenerator()) {
            generator.write(1);
            JsonException exception = assertThrows(JsonException.class, () -> generator.writeBinary(new byte[] {2}));
            assertThat(exception.getMessage(), containsString("Multiple values"));
        }
        assertThat(target.generatedJson(), is("1"));
    }

    @ParameterizedTest
    @EnumSource(GeneratorMethod.class)
    void requiresObjectKeyBeforeBinary(GeneratorMethod method) {
        GeneratorMethod.Target target = method.createTarget();
        try (JsonGenerator generator = target.createGenerator()) {
            generator.writeObjectStart();
            assertThrows(JsonException.class, () -> generator.writeBinary(new byte[] {1}));
            generator.writeBinary("value", new byte[] {2}).writeObjectEnd();
        }
        assertThat(target.generatedJson(), is("{\"value\":\"Ag==\"}"));
    }

    private static void writeMixedArray(JsonGenerator generator) {
        generator.writeArrayStart()
                .writeBinary(new byte[] {1})
                .writeBinary(new byte[] {2})
                .writeBinary(new byte[0])
                .write(7)
                .writeNull()
                .writeArrayStart()
                .writeBinary(new byte[] {3})
                .writeArrayEnd()
                .writeBinary(new byte[] {4})
                .writeArrayEnd();
    }
}
