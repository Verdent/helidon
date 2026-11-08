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

package io.helidon.json.smile;

import java.io.ByteArrayOutputStream;
import java.io.IOException;

import io.helidon.json.JsonException;
import io.helidon.json.JsonGenerator;

import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.dataformat.smile.SmileFactory;
import org.junit.jupiter.api.Test;

import static org.hamcrest.CoreMatchers.containsString;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.nullValue;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SmileGeneratorBinaryTest {
    @Test
    void preservesBinaryArrayAndObjectEncoding() throws IOException {
        for (boolean raw : new boolean[] {false, true}) {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            SmileConfig config = SmileConfig.builder().rawBinaryEnabled(raw).build();
            try (JsonGenerator generator = SmileGenerator.create(output, config)) {
                generator.writeArrayStart()
                        .writeBinary(new byte[] {1})
                        .writeBinary(new byte[0])
                        .write(7)
                        .writeObjectStart()
                        .writeKey("payload")
                        .writeBinary(new byte[] {2})
                        .writeObjectEnd()
                        .writeArrayEnd();
            }
            try (var parser = new SmileFactory().createParser(output.toByteArray())) {
                assertThat(parser.nextToken(), is(JsonToken.START_ARRAY));
                assertThat(parser.nextToken(), is(JsonToken.VALUE_EMBEDDED_OBJECT));
                assertThat(parser.getBinaryValue(), is(new byte[] {1}));
                assertThat(parser.nextToken(), is(JsonToken.VALUE_EMBEDDED_OBJECT));
                assertThat(parser.getBinaryValue(), is(new byte[0]));
                assertThat(parser.nextToken(), is(JsonToken.VALUE_NUMBER_INT));
                assertThat(parser.getIntValue(), is(7));
                assertThat(parser.nextToken(), is(JsonToken.START_OBJECT));
                assertThat(parser.nextToken(), is(JsonToken.FIELD_NAME));
                assertThat(parser.currentName(), is("payload"));
                assertThat(parser.nextToken(), is(JsonToken.VALUE_EMBEDDED_OBJECT));
                assertThat(parser.getBinaryValue(), is(new byte[] {2}));
                assertThat(parser.nextToken(), is(JsonToken.END_OBJECT));
                assertThat(parser.nextToken(), is(JsonToken.END_ARRAY));
                assertThat(parser.nextToken(), nullValue());
            }
        }
    }

    @Test
    void rejectsAnotherRootAfterBinary() {
        for (boolean raw : new boolean[] {false, true}) {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            SmileConfig config = SmileConfig.builder().rawBinaryEnabled(raw).build();
            try (JsonGenerator generator = SmileGenerator.create(output, config)) {
                generator.writeBinary(new byte[] {1});
                JsonException exception = assertThrows(JsonException.class, () -> generator.writeBinary(new byte[] {2}));
                assertThat(exception.getMessage(), containsString("Multiple values"));
                assertThrows(JsonException.class, () -> generator.write(3));
            }
        }
    }

    @Test
    void rejectsBinaryAfterAnotherRoot() {
        for (boolean raw : new boolean[] {false, true}) {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            SmileConfig config = SmileConfig.builder().rawBinaryEnabled(raw).build();
            try (JsonGenerator generator = SmileGenerator.create(output, config)) {
                generator.write(1);
                JsonException exception = assertThrows(JsonException.class, () -> generator.writeBinary(new byte[] {2}));
                assertThat(exception.getMessage(), containsString("Multiple values"));
            }
        }
    }
}
