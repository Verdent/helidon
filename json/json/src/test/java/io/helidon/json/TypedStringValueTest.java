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

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TypedStringValueTest {

    @ParameterizedTest
    @ValueSource(strings = {
            "00000000-0000-0000-0000-000000000000",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            "550e8400-e29b-41d4-a716-446655440000",
            "550E8400-E29B-41D4-A716-446655440000"
    })
    void testUuidFastForms(String value) {
        JsonParser parser = JsonParser.create('"' + value + "\",0");

        assertThat(parser.readUuid(), is(UUID.fromString(value)));
        assertThat(parser.nextToken(), is((byte) ','));
        assertThat(parser.nextToken(), is((byte) '0'));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void testUuidAcrossParserImplementations(ParserMethod parserMethod) {
        String value = "550e8400-e29b-41d4-a716-446655440000";
        JsonParser parser = parserMethod.createParser('"' + value + '"', 6);

        assertThat(parser.readUuid(), is(UUID.fromString(value)));
        assertThat(parser.hasNext(), is(false));
    }

    @Test
    void testUuidRespectsLogicalSlice() {
        String value = "550e8400-e29b-41d4-a716-446655440000";
        byte[] json = ('x' + ('"' + value + '"') + 'x').getBytes(StandardCharsets.UTF_8);
        JsonParser parser = JsonParser.create(json, 1, value.length() + 2);

        assertThat(parser.readUuid(), is(UUID.fromString(value)));
        assertThat(parser.hasNext(), is(false));

        JsonParser incompleteParser = JsonParser.create(json, 1, value.length() + 1);
        assertThrows(JsonException.class, incompleteParser::readUuid);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "1-1-1-1-1",
            "+1-+1-+1-+1-+1",
            "\\u003550e8400-e29b-41d4-a716-446655440000"
    })
    void testUuidValidFallbackForms(String jsonValue) {
        JsonParser parser = JsonParser.create('"' + jsonValue + '"');
        String decoded = JsonParser.create('"' + jsonValue + '"').readString();

        assertThat(parser.readUuid(), is(UUID.fromString(decoded)));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "550e8400-e29b-41d4-a716-44665544000g",
            "550e8400_e29b-41d4-a716-446655440000",
            "550e8400-e29b-41d4-a716-4466554400000"
    })
    void testUuidInvalidFormsRetainJdkException(String value) {
        JsonParser parser = JsonParser.create('"' + value + '"');

        assertThrows(IllegalArgumentException.class, parser::readUuid);
    }

    @Test
    void testUuidMalformedJsonRetainsJsonException() {
        JsonParser parser = JsonParser.create(new byte[] {'"', '0', 0x1f, '"'});

        assertThrows(JsonException.class, parser::readUuid);
    }

    @Test
    void testUuidUnterminatedStringRetainsDiagnostic() {
        String json = "\"550e8400-e29b-41d4-a716-446655440000";
        JsonException expected = assertThrows(JsonException.class, JsonParser.create(json)::readString);
        JsonException actual = assertThrows(JsonException.class, JsonParser.create(json)::readUuid);

        assertThat(actual.getMessage(), is(expected.getMessage()));
    }

    @Test
    void testUuidNullIsRejectedAsJsonException() {
        JsonParser parser = JsonParser.create("null");

        assertThrows(JsonException.class, parser::readUuid);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "2023-10-15",
            "2000-02-29",
            "0000-01-01",
            "9999-12-31"
    })
    void testLocalDateFastForms(String value) {
        JsonParser parser = JsonParser.create('"' + value + "\",0");

        assertThat(parser.readLocalDate(), is(LocalDate.parse(value)));
        assertThat(parser.nextToken(), is((byte) ','));
        assertThat(parser.nextToken(), is((byte) '0'));
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void testLocalDateAcrossParserImplementations(ParserMethod parserMethod) {
        String value = "2000-02-29";
        JsonParser parser = parserMethod.createParser('"' + value + '"', 6);

        assertThat(parser.readLocalDate(), is(LocalDate.parse(value)));
        assertThat(parser.hasNext(), is(false));
    }

    @Test
    void testLocalDateRespectsLogicalSlice() {
        String value = "2000-02-29";
        byte[] json = ('x' + ('"' + value + '"') + 'x').getBytes(StandardCharsets.UTF_8);
        JsonParser parser = JsonParser.create(json, 1, value.length() + 2);

        assertThat(parser.readLocalDate(), is(LocalDate.parse(value)));
        assertThat(parser.hasNext(), is(false));

        JsonParser incompleteParser = JsonParser.create(json, 1, value.length() + 1);
        assertThrows(JsonException.class, incompleteParser::readLocalDate);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "+10000-01-01",
            "-0001-01-01",
            "\\u0032\\u0030\\u0032\\u0033-10-15"
    })
    void testLocalDateValidFallbackForms(String jsonValue) {
        JsonParser parser = JsonParser.create('"' + jsonValue + '"');
        String decoded = JsonParser.create('"' + jsonValue + '"').readString();

        assertThat(parser.readLocalDate(), is(LocalDate.parse(decoded)));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "1900-02-29",
            "2023-00-01",
            "2023-01-00",
            "2023-13-01",
            "2023-01-32"
    })
    void testLocalDateInvalidFormsRetainJdkException(String value) {
        JsonParser parser = JsonParser.create('"' + value + '"');

        assertThrows(DateTimeParseException.class, parser::readLocalDate);
    }

    @Test
    void testLocalDateUnterminatedStringRetainsDiagnostic() {
        String json = "\"2023-01-01";
        JsonException expected = assertThrows(JsonException.class, JsonParser.create(json)::readString);
        JsonException actual = assertThrows(JsonException.class, JsonParser.create(json)::readLocalDate);

        assertThat(actual.getMessage(), is(expected.getMessage()));
    }

    @Test
    void testLocalDateNullIsRejectedAsJsonException() {
        JsonParser parser = JsonParser.create("null");

        assertThrows(JsonException.class, parser::readLocalDate);
    }

    @Test
    void testObjectStartParserForwardsTypedReads() {
        UUID uuid = UUID.fromString("550e8400-e29b-41d4-a716-446655440000");
        JsonParser uuidParser = ObjectStartParser.create(typedReadProbe("readUuid", uuid));
        assertThat(uuidParser.nextToken(), is((byte) '"'));
        assertThat(uuidParser.readUuid(), is(uuid));

        LocalDate localDate = LocalDate.of(2000, 2, 29);
        JsonParser localDateParser = ObjectStartParser.create(typedReadProbe("readLocalDate", localDate));
        assertThat(localDateParser.nextToken(), is((byte) '"'));
        assertThat(localDateParser.readLocalDate(), is(localDate));

        OffsetDateTime offsetDateTime = OffsetDateTime.parse("2023-10-15T14:30:45Z");
        JsonParser offsetDateTimeParser = ObjectStartParser.create(typedReadProbe("readOffsetDateTime", offsetDateTime));
        assertThat(offsetDateTimeParser.nextToken(), is((byte) '"'));
        assertThat(offsetDateTimeParser.readOffsetDateTime(), is(offsetDateTime));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "2023-10-15T14:30Z",
            "2023-10-15T14:30+02:30",
            "2023-10-15T14:30:45Z",
            "2023-10-15T14:30:45.1Z",
            "2023-10-15T14:30:45.123456789Z",
            "2023-10-15T14:30:45+02:30",
            "2023-10-15T14:30:45-02:30",
            "2023-10-15T14:30:45+02:30:15",
            "2000-02-29T00:00:00-18:00",
            "0000-01-01T00:00:00+18:00"
    })
    void testOffsetDateTimeFastForms(String value) {
        JsonParser parser = JsonParser.create('"' + value + "\",0");

        assertThat(parser.readOffsetDateTime(), is(OffsetDateTime.parse(value)));
        assertThat(parser.nextToken(), is((byte) ','));
        assertThat(parser.nextToken(), is((byte) '0'));
    }

    @Test
    void testOffsetDateTimeOwnOutputMatrix() {
        for (int nano : new int[] {0, 1, 1_000, 1_000_000, 100_000_000, 999_999_999}) {
            for (ZoneOffset offset : new ZoneOffset[] {
                    ZoneOffset.UTC,
                    ZoneOffset.ofHoursMinutesSeconds(2, 30, 15),
                    ZoneOffset.ofHours(-18)}) {
                OffsetDateTime expected = OffsetDateTime.of(2000, 2, 29, 23, 59, 58, nano, offset);
                JsonParser parser = JsonParser.create('"' + expected.toString() + '"');

                assertThat(parser.readOffsetDateTime(), is(expected));
            }
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void testOffsetDateTimeAcrossParserImplementations(ParserMethod parserMethod) {
        String value = "2023-10-15T14:30:45.123456789+02:30:15";
        JsonParser parser = parserMethod.createParser('"' + value + '"', 6);

        assertThat(parser.readOffsetDateTime(), is(OffsetDateTime.parse(value)));
        assertThat(parser.hasNext(), is(false));
    }

    @Test
    void testOffsetDateTimeRespectsLogicalSlice() {
        String value = "2023-10-15T14:30:45.123456789Z";
        byte[] json = ('x' + ('"' + value + '"') + 'x').getBytes(StandardCharsets.UTF_8);
        JsonParser parser = JsonParser.create(json, 1, value.length() + 2);

        assertThat(parser.readOffsetDateTime(), is(OffsetDateTime.parse(value)));
        assertThat(parser.hasNext(), is(false));

        JsonParser incompleteParser = JsonParser.create(json, 1, value.length() + 1);
        assertThrows(JsonException.class, incompleteParser::readOffsetDateTime);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "+10000-01-01T00:00Z",
            "-0001-01-01T00:00Z",
            "2023-10-15T14:30:45+01",
            "2023-01-01T00:00:00.Z",
            "\\u0032\\u0030\\u0032\\u0033-10-15T14:30:45Z"
    })
    void testOffsetDateTimeValidFallbackForms(String jsonValue) {
        JsonParser parser = JsonParser.create('"' + jsonValue + '"');
        String decoded = JsonParser.create('"' + jsonValue + '"').readString();

        assertThat(parser.readOffsetDateTime(), is(OffsetDateTime.parse(decoded)));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "1900-02-29T00:00:00Z",
            "2023-00-01T00:00:00Z",
            "2023-01-00T00:00:00Z",
            "2023-01-01T24:00:00Z",
            "2023-01-01T00:60:00Z",
            "2023-01-01T00:00:60Z",
            "2023-01-01T00:00:00.1234567890Z",
            "2023-01-01T00:00:00+18:01",
            "2023-01-01T00:00:00+00:60",
            "2023-01-01T00:00:00+00:00:60"
    })
    void testOffsetDateTimeInvalidFormsRetainJdkException(String value) {
        JsonParser parser = JsonParser.create('"' + value + '"');

        assertThrows(DateTimeParseException.class, parser::readOffsetDateTime);
    }

    @Test
    void testOffsetDateTimeEscapedInvalidValueRetainsJdkException() {
        JsonParser parser = JsonParser.create("\"2023-01-01T00:00:00\\u0058\"");

        assertThrows(DateTimeParseException.class, parser::readOffsetDateTime);
    }

    @Test
    void testOffsetDateTimeMalformedJsonRetainsJsonException() {
        JsonParser parser = JsonParser.create(new byte[] {'"', '2', '0', '2', '3', 0x1f, '"'});

        assertThrows(JsonException.class, parser::readOffsetDateTime);
    }

    @Test
    void testOffsetDateTimeUnterminatedStringRetainsDiagnostic() {
        String json = "\"2023-01-01T00:00";
        JsonException expected = assertThrows(JsonException.class, JsonParser.create(json)::readString);
        JsonException actual = assertThrows(JsonException.class, JsonParser.create(json)::readOffsetDateTime);

        assertThat(actual.getMessage(), is(expected.getMessage()));
    }

    @Test
    void testOffsetDateTimeNullIsRejectedAsJsonException() {
        JsonParser parser = JsonParser.create("null");

        assertThrows(JsonException.class, parser::readOffsetDateTime);
    }

    private static JsonParser typedReadProbe(String methodName, Object result) {
        return (JsonParser) Proxy.newProxyInstance(JsonParser.class.getClassLoader(),
                                                  new Class<?>[] {JsonParser.class},
                                                  (proxy, method, args) -> {
                                                      if (method.getName().equals(methodName)) {
                                                          return result;
                                                      }
                                                      if (method.getName().equals("currentByte")) {
                                                          return (byte) '"';
                                                      }
                                                      throw new AssertionError("Unexpected parser call: " + method.getName());
                                                  });
    }
}
