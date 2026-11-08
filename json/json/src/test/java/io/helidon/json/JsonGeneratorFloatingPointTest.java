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

import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.StringJoiner;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.hamcrest.CoreMatchers.anyOf;
import static org.hamcrest.CoreMatchers.instanceOf;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.sameInstance;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class JsonGeneratorFloatingPointTest {
    @ParameterizedTest
    @EnumSource(GeneratorMethod.class)
    void matchesJdkTextAtFloatBoundaries(GeneratorMethod method) {
        List<Float> values = new ArrayList<>(List.of(0.0f, -0.0f, Float.MIN_VALUE, Float.MIN_NORMAL,
                                                   Float.MAX_VALUE, -Float.MAX_VALUE, Math.nextDown(Float.MAX_VALUE),
                                                   -Math.nextDown(Float.MAX_VALUE), Float.NaN, Float.POSITIVE_INFINITY,
                                                   Float.NEGATIVE_INFINITY, Float.intBitsToFloat(0xffa12345)));
        for (int exponent = -149; exponent <= 127; exponent++) {
            float value = Math.scalb(1.0f, exponent);
            values.addAll(List.of(Math.nextDown(value), value, Math.nextUp(value),
                                 -Math.nextDown(value), -value, -Math.nextUp(value)));
        }
        for (int exponent = -45; exponent <= 38; exponent++) {
            float value = Float.parseFloat("1e" + exponent);
            values.addAll(List.of(Math.nextDown(value), value, Math.nextUp(value),
                                 -Math.nextDown(value), -value, -Math.nextUp(value)));
        }
        assertFloats(method, values);
    }

    @ParameterizedTest
    @EnumSource(GeneratorMethod.class)
    void matchesJdkTextAtDoubleBoundaries(GeneratorMethod method) {
        List<Double> values = new ArrayList<>(List.of(0.0, -0.0, Double.MIN_VALUE, Double.MIN_NORMAL,
                                                    Double.MAX_VALUE, -Double.MAX_VALUE, Math.nextDown(Double.MAX_VALUE),
                                                    -Math.nextDown(Double.MAX_VALUE), Double.NaN, Double.POSITIVE_INFINITY,
                                                    Double.NEGATIVE_INFINITY, Double.longBitsToDouble(0xfff123456789abcdL)));
        for (int exponent = -1074; exponent <= 1023; exponent++) {
            double value = Math.scalb(1.0, exponent);
            values.addAll(List.of(Math.nextDown(value), value, Math.nextUp(value),
                                 -Math.nextDown(value), -value, -Math.nextUp(value)));
        }
        for (int exponent = -323; exponent <= 308; exponent++) {
            double value = Double.parseDouble("1e" + exponent);
            values.addAll(List.of(Math.nextDown(value), value, Math.nextUp(value),
                                 -Math.nextDown(value), -value, -Math.nextUp(value)));
        }
        assertDoubles(method, values);
    }

    @ParameterizedTest
    @EnumSource(GeneratorMethod.class)
    void matchesJdkTextForDeterministicBitPatterns(GeneratorMethod method) {
        Random random = new Random(271828);
        List<Float> floats = new ArrayList<>();
        List<Double> doubles = new ArrayList<>();
        for (int i = 0; i < 50_000; i++) {
            floats.add(Float.intBitsToFloat(random.nextInt()));
            doubles.add(Double.longBitsToDouble(random.nextLong()));
        }
        assertFloats(method, floats);
        assertDoubles(method, doubles);
    }

    @ParameterizedTest
    @EnumSource(GeneratorMethod.class)
    void preservesPrecisionWhenAlternatingTypesAndLengths(GeneratorMethod method) {
        GeneratorMethod.Target target = method.createTarget();
        try (JsonGenerator generator = target.createPrettyGenerator()) {
            generator.writeObjectStart()
                    .write("large", Double.MAX_VALUE)
                    .write(JsonKey.create("float"), 0.1f)
                    .writeKey("small")
                    .write(Double.MIN_VALUE)
                    .write("negativeZero", -0.0f)
                    .write("nan", Double.NaN)
                    .write("short", 1.0)
                    .write("floatMinimum", Float.MIN_VALUE)
                    .write("zero", 0.0)
                    .writeObjectEnd();
        }
        assertThat(target.generatedJson(), is("""
                {
                   "large": 1.7976931348623157E308,
                   "float": 0.1,
                   "small": 4.9E-324,
                   "negativeZero": -0.0,
                   "nan": "NaN",
                   "short": 1.0,
                   "floatMinimum": 1.4E-45,
                   "zero": 0.0
                }"""));
    }

    @Test
    void preservesNumberTextAtEveryBufferAlignment() {
        for (int length = 0; length <= 1050; length++) {
            String padding = "x".repeat(length);
            GeneratorMethod.Target target = GeneratorMethod.OUTPUT_STREAM.createTarget();
            try (JsonGenerator generator = target.createGenerator()) {
                generator.writeArrayStart()
                        .write(padding)
                        .write(Double.MAX_VALUE)
                        .write(Float.MIN_VALUE)
                        .write(-0.0)
                        .write(0.1f)
                        .write(Double.MIN_VALUE)
                        .writeArrayEnd();
            }
            assertThat("padding length " + length, target.generatedJson(),
                       is("[\"" + padding + "\",1.7976931348623157E308,1.4E-45,-0.0,0.1,4.9E-324]"));
        }
    }

    @Test
    void preservesFailureCauseAndCallerOwnership() {
        FailingStream stream = new FailingStream();
        RuntimeException exception = assertThrows(RuntimeException.class, () -> {
            try (JsonGenerator generator = JsonGenerator.create(stream)) {
                generator.writeArrayStart();
                for (int i = 0; i < 128; i++) {
                    generator.write(Double.MAX_VALUE);
                }
                generator.writeArrayEnd();
            }
        });
        assertThat(exception, anyOf(instanceOf(JsonException.class), instanceOf(UncheckedIOException.class)));
        assertThat(exception.getCause(), sameInstance(stream.failure));
        assertThat(stream.closed, is(false));
    }

    private static void assertFloats(GeneratorMethod method, List<Float> values) {
        for (int start = 0; start < values.size(); start += 64) {
            GeneratorMethod.Target target = method.createTarget();
            StringJoiner expected = new StringJoiner(",", "[", "]");
            try (JsonGenerator generator = target.createGenerator()) {
                generator.writeArrayStart();
                for (int i = start; i < Math.min(start + 64, values.size()); i++) {
                    float value = values.get(i);
                    String text = Float.toString(value);
                    expected.add(Float.isFinite(value) ? text : "\"" + text + "\"");
                    generator.write(value);
                }
                generator.writeArrayEnd();
            }
            assertThat("float batch " + start, target.generatedJson(), is(expected.toString()));
        }
    }

    private static void assertDoubles(GeneratorMethod method, List<Double> values) {
        for (int start = 0; start < values.size(); start += 64) {
            GeneratorMethod.Target target = method.createTarget();
            StringJoiner expected = new StringJoiner(",", "[", "]");
            try (JsonGenerator generator = target.createGenerator()) {
                generator.writeArrayStart();
                for (int i = start; i < Math.min(start + 64, values.size()); i++) {
                    double value = values.get(i);
                    String text = Double.toString(value);
                    expected.add(Double.isFinite(value) ? text : "\"" + text + "\"");
                    generator.write(value);
                }
                generator.writeArrayEnd();
            }
            assertThat("double batch " + start, target.generatedJson(), is(expected.toString()));
        }
    }

    private static final class FailingStream extends OutputStream {
        private final IOException failure = new IOException("sink failed");
        private boolean closed;

        @Override
        public void write(int value) throws IOException {
            throw failure;
        }

        @Override
        public void write(byte[] value, int offset, int length) throws IOException {
            throw failure;
        }

        @Override
        public void close() {
            closed = true;
        }
    }
}
