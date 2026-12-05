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
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.Period;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TypedStringValueTest {

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void instantUsesIsoInstantGrammarAndPreservesTheFollowingToken(ParserMethod method) {
        for (String value : List.of("1970-01-01T00:00:00Z", "2024-02-29T23:59:59.123456789-05:45",
                                    "2016-12-31T23:59:60Z", "2024-01-31T24:00:00Z", "+10000-01-01T00:00:00Z")) {
            JsonParser parser = method.createParser('"' + value + "\",2", 6);
            assertThat(parser.readInstant(), is(Instant.parse(value)));
            assertThat(parser.nextToken(), is((byte) ','));
        }
        JsonParser noSeconds = method.createParser("\"2024-01-01T10:20Z\"", 6);
        assertThrows(DateTimeParseException.class, noSeconds::readInstant);
        assertThrows(JsonException.class, method.createParser("null", 6)::readInstant);
    }

    @Test
    void instantCannotUseAClosingQuoteOutsideTheInputSlice() {
        String value = "2024-01-01T00:00:00Z";
        byte[] source = ("p\"" + value + "\",2").getBytes(StandardCharsets.US_ASCII);
        var complete = JsonParser.create(source, 1, value.length() + 2);
        assertThat(complete.readInstant(), is(Instant.parse(value)));
        assertThat(complete.hasNext(), is(false));
        var truncated = JsonParser.create(source, 1, value.length() + 1);
        assertThrows(JsonException.class, truncated::readInstant);
    }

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
    void rejectsInvalidHexAtEveryUuidDigit() {
        String uuid = "550e8400-e29b-41d4-a716-446655440000";
        for (int i = 0; i < uuid.length(); i++) {
            if (uuid.charAt(i) != '-') {
                String invalid = uuid.substring(0, i) + 'g' + uuid.substring(i + 1);
                var parser = JsonParser.create(('"' + invalid + '"').getBytes(StandardCharsets.US_ASCII));
                assertThrows(IllegalArgumentException.class, parser::readUuid);
            }
        }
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

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void durationReadsCanonicalAndFallbackForms(ParserMethod method) {
        for (String value : List.of("PT0S", "PT5M", "PT1M30S", "PT2H3M4.000000001S", "PT0.12345678S",
                                    "PT999999999H999999999M999999999.999999999S", "P2DT3H", "-PT0.25S",
                                    "pT-1h2m", "PT1,5S", "PT1000000000S", "P\\u00540.5S")) {
            String json = '"' + value + "\",2";
            Duration expected = Duration.parse(JsonParser.create(json).readString());
            JsonParser parser = method.createParser(json, 6);
            assertThat(parser.readDuration(), is(expected));
            assertThat(parser.nextToken(), is((byte) ','));
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void durationRejectsInvalidComponentsAndNull(ParserMethod method) {
        for (String value : List.of("PT", "PTH", "PT1H2H", "PT1S1M", "PT1.25M", "PT0.1234567890S",
                                    "PT9223372036854775808S")) {
            JsonParser parser = method.createParser('"' + value + "\",2", 6);
            assertThrows(DateTimeParseException.class, parser::readDuration);
            assertThat(parser.nextToken(), is((byte) ','));
        }
        assertThrows(JsonException.class, method.createParser("null", 6)::readDuration);
    }

    @Test
    void durationRequiresTheClosingQuoteInsideTheSlice() {
        String value = "PT0.123456789S";
        byte[] source = ("p\"" + value + "\",2").getBytes(StandardCharsets.US_ASCII);
        JsonParser complete = JsonParser.create(source, 1, value.length() + 2);
        assertThat(complete.readDuration(), is(Duration.parse(value)));
        assertThat(complete.hasNext(), is(false));
        JsonParser truncated = JsonParser.create(source, 1, value.length() + 1);
        assertThrows(JsonException.class, truncated::readDuration);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void periodReadsDateComponentsAndPreservesTheFollowingToken(ParserMethod method) {
        for (String value : List.of("P0D", "P14M", "P1Y3M2W5D", "P306783378W1D", "P2147483647Y",
                                    "p2w", "-P3M", "P-1Y2M", "P\\u0032M")) {
            String json = '"' + value + "\",7";
            Period expected = Period.parse(JsonParser.create(json).readString());
            JsonParser parser = method.createParser(json, 6);
            assertThat(parser.readPeriod(), is(expected));
            assertThat(parser.nextToken(), is((byte) ','));
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void periodRejectsInvalidOrderOverflowAndNull(ParserMethod method) {
        for (String value : List.of("P", "PT1M", "P1D2W", "P1Y2Y", "P1.5D", "P2147483648M")) {
            JsonParser parser = method.createParser('"' + value + "\",7", 6);
            assertThrows(DateTimeParseException.class, parser::readPeriod);
            assertThat(parser.nextToken(), is((byte) ','));
        }
        JsonParser overflow = method.createParser("\"P306783379W\",7", 6);
        assertThrows(ArithmeticException.class, overflow::readPeriod);
        assertThat(overflow.nextToken(), is((byte) ','));
        assertThrows(JsonException.class, method.createParser("null", 6)::readPeriod);
    }

    @Test
    void periodRequiresTheClosingQuoteInsideTheSlice() {
        byte[] source = "p\"P3M\",7".getBytes(StandardCharsets.US_ASCII);
        JsonParser complete = JsonParser.create(source, 1, 5);
        assertThat(complete.readPeriod(), is(Period.ofMonths(3)));
        assertThat(complete.hasNext(), is(false));
        JsonParser truncated = JsonParser.create(source, 1, 4);
        assertThrows(JsonException.class, truncated::readPeriod);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void zonedDateTimePreservesTheInstantAndNamedZone(ParserMethod method) {
        for (String value : List.of("2024-10-27T02:30:00+02:00[Europe/Prague]",
                                    "2024-10-27T02:30:00+01:00[Europe/Prague]",
                                    "2024-03-31T02:30:00+01:00[Europe/Prague]",
                                    "2024-07-01T10:15:30.123456789Z[Europe/Prague]",
                                    "2024-01-11T09:30+05:30", "2024-01-11T09:30Z",
                                    "2024-01-11T09:30+05:30[Asia\\u002fKolkata]",
                                    "2024-01-11T09:30:07Z[UTC]",
                                    "2024-01-11T09:30:07+02:00[GMT]",
                                    "2024-01-11T09:30:07-03:00[UT]",
                                    "2024-01-11T09:30:07Z[UTC+01:00]",
                                    "+10000-01-11T09:30Z[UTC]")) {
            String json = '"' + value + "\",2";
            ZonedDateTime expected = ZonedDateTime.parse(JsonParser.create(json).readString());
            JsonParser parser = method.createParser(json, 6);
            assertThat(parser.readZonedDateTime(), is(expected));
            assertThat(parser.nextToken(), is((byte) ','));
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void zonedDateTimeRejectsInvalidValuesAndPreservesTheFollowingToken(ParserMethod method) {
        for (String value : List.of("2024-01-11T09:30Z[Unknown/Place]", "2024-01-11T09:30Z[Europe/Prague",
                                    "2024-01-11T09:30Z[Europe/Prague]x", "2024-01-11T09:30[Europe/Prague]",
                                    "2024-02-30T09:30Z[Europe/Prague]", "2024-01-11T09:30+19:00[Europe/Prague]")) {
            JsonParser parser = method.createParser('"' + value + "\",2", 6);
            assertThrows(DateTimeParseException.class, parser::readZonedDateTime);
            assertThat(parser.nextToken(), is((byte) ','));
        }
        assertThrows(JsonException.class, method.createParser("null", 6)::readZonedDateTime);
    }

    @Test
    void regionNamesWithTheSameHashRequireAnExactMatch() {
        String known = "America/Chicago";
        String unknown = "America/DIicago";
        assertThat(unknown.hashCode(), is(known.hashCode()));

        String timestamp = "2024-01-11T09:30:07Z";
        String valid = timestamp + '[' + known + ']';
        JsonParser parser = JsonParser.create(('"' + valid + '"').getBytes(StandardCharsets.US_ASCII));
        assertThat(parser.readZonedDateTime(), is(ZonedDateTime.parse(valid)));

        String invalid = timestamp + '[' + unknown + ']';
        JsonParser other = JsonParser.create(('"' + invalid + '"').getBytes(StandardCharsets.US_ASCII));
        assertThrows(DateTimeParseException.class, other::readZonedDateTime);
    }

    @Test
    void zonedDateTimeRequiresTheClosingQuoteInsideTheSlice() {
        String value = "2024-10-27T02:30+01:00[Europe/Prague]";
        byte[] source = ("p\"" + value + "\",2").getBytes(StandardCharsets.US_ASCII);
        JsonParser complete = JsonParser.create(source, 1, value.length() + 2);
        assertThat(complete.readZonedDateTime(), is(ZonedDateTime.parse(value)));
        assertThat(complete.hasNext(), is(false));
        JsonParser truncated = JsonParser.create(source, 1, value.length() + 1);
        assertThrows(JsonException.class, truncated::readZonedDateTime);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void localTimeReadsIsoStringsAndPreservesTheFollowingToken(ParserMethod method) {
        for (String value : List.of("09:30", "23:59:58", "12:30:45.", "09\\u003a30", "01:02:03.4",
                                    "01:02:03.000001", "23:59:59.12345678", "00:00:00.000000001")) {
            String json = '"' + value + "\",2";
            LocalTime expected = LocalTime.parse(JsonParser.create(json).readString());
            JsonParser parser = method.createParser(json, 6);
            assertThat(parser.readLocalTime(), is(expected));
            assertThat(parser.nextToken(), is((byte) ','));
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void localTimeRejectsInvalidClocksOffsetsAndNull(ParserMethod method) {
        for (String value : List.of("24:00", "12:60", "23:59:60", "10:20Z", "01:02:03.123+01:00",
                                    "10:20:30.1234567890")) {
            JsonParser parser = method.createParser('"' + value + "\",2", 6);
            assertThrows(DateTimeParseException.class, parser::readLocalTime);
            assertThat(parser.nextToken(), is((byte) ','));
        }
        assertThrows(JsonException.class, method.createParser("null", 6)::readLocalTime);
    }

    @ParameterizedTest
    @ValueSource(strings = {"09:30", "23:59:59.123456789"})
    void localTimeRequiresTheClosingQuoteInsideTheSlice(String value) {
        byte[] source = ("p\"" + value + "\",2").getBytes(StandardCharsets.US_ASCII);
        JsonParser complete = JsonParser.create(source, 1, value.length() + 2);
        assertThat(complete.readLocalTime(), is(LocalTime.parse(value)));
        assertThat(complete.hasNext(), is(false));
        JsonParser truncated = JsonParser.create(source, 1, value.length() + 1);
        assertThrows(JsonException.class, truncated::readLocalTime);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void localDateTimeReadsIsoStringsAndPreservesTheFollowingToken(ParserMethod method) {
        for (String value : List.of("2024-02-29T23:59", "2024-02-29T23:59:58.1",
                                    "2024-02-29T23:59:58.123456789", "+10000-01-01t00:00",
                                    "2024-02-29\\u005423:59:58")) {
            String json = '"' + value + "\",2";
            LocalDateTime expected = LocalDateTime.parse(JsonParser.create(json).readString());
            JsonParser parser = method.createParser(json, 6);
            assertThat(parser.readLocalDateTime(), is(expected));
            assertThat(parser.nextToken(), is((byte) ','));
        }
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void localDateTimeRejectsOffsetsInvalidDatesAndNull(ParserMethod method) {
        for (String value : List.of("2024-02-29T23:59Z", "2024-02-29T23:59:58.123456789+05:45",
                                    "1900-02-29T00:00", "2024-02-29T24:00:00")) {
            JsonParser parser = method.createParser('"' + value + "\",2", 6);
            assertThrows(DateTimeParseException.class, parser::readLocalDateTime);
            assertThat(parser.nextToken(), is((byte) ','));
        }
        assertThrows(JsonException.class, method.createParser("null", 6)::readLocalDateTime);
    }

    @Test
    void localDateTimeRequiresTheClosingQuoteInsideTheSlice() {
        String value = "2024-02-29T23:59";
        byte[] source = ("p\"" + value + "\",2").getBytes(StandardCharsets.US_ASCII);
        JsonParser complete = JsonParser.create(source, 1, value.length() + 2);
        assertThat(complete.readLocalDateTime(), is(LocalDateTime.parse(value)));
        assertThat(complete.hasNext(), is(false));
        JsonParser truncated = JsonParser.create(source, 1, value.length() + 1);
        assertThrows(JsonException.class, truncated::readLocalDateTime);
    }

    @ParameterizedTest
    @EnumSource(ParserMethod.class)
    void temporalReadsPreservePropertyOmission(ParserMethod method) {
        String json = "{\"start\":\"2024-02-29T23:59\", \"kind\":\"appointment\", \"end\":\"09:30\","
                + " \"delay\":\"PT15M\", \"zoned\":\"2024-02-29T23:59Z[Asia/Kolkata]\"}";
        JsonParser source = method.createParser(json, 6);
        source.nextToken();
        JsonParser replay = ObjectStartParser.create(source, 1);
        JsonStringMatcher names = JsonStringMatcher.create("start", "end", "delay", "zoned");
        replay.nextToken();
        assertThat(replay.readProperty(names), is(0));
        assertThat(replay.readLocalDateTime(), is(LocalDateTime.of(2024, 2, 29, 23, 59)));
        assertThat(replay.nextProperty(names), is(1));
        assertThat(replay.readLocalTime(), is(LocalTime.of(9, 30)));
        assertThat(replay.nextProperty(names), is(2));
        assertThat(replay.readDuration(), is(Duration.ofMinutes(15)));
        assertThat(replay.nextProperty(names), is(3));
        assertThat(replay.readZonedDateTime(), is(ZonedDateTime.parse("2024-02-29T23:59Z[Asia/Kolkata]")));
        assertThat(replay.nextProperty(names), is(JsonParser.END_OBJECT));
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

        LocalTime localTime = LocalTime.of(9, 30);
        JsonParser localTimeParser = ObjectStartParser.create(typedReadProbe("readLocalTime", localTime));
        assertThat(localTimeParser.nextToken(), is((byte) '"'));
        assertThat(localTimeParser.readLocalTime(), is(localTime));

        Duration duration = Duration.ofMillis(250);
        JsonParser durationParser = ObjectStartParser.create(typedReadProbe("readDuration", duration));
        assertThat(durationParser.nextToken(), is((byte) '"'));
        assertThat(durationParser.readDuration(), is(duration));

        Period period = Period.ofMonths(1);
        JsonParser periodParser = ObjectStartParser.create(typedReadProbe("readPeriod", period));
        assertThat(periodParser.nextToken(), is((byte) '"'));
        assertThat(periodParser.readPeriod(), is(period));

        LocalDateTime localDateTime = LocalDateTime.of(2000, 2, 29, 12, 30);
        JsonParser localDateTimeParser = ObjectStartParser.create(typedReadProbe("readLocalDateTime", localDateTime));
        assertThat(localDateTimeParser.nextToken(), is((byte) '"'));
        assertThat(localDateTimeParser.readLocalDateTime(), is(localDateTime));

        OffsetDateTime offsetDateTime = OffsetDateTime.parse("2023-10-15T14:30:45Z");
        JsonParser offsetDateTimeParser = ObjectStartParser.create(typedReadProbe("readOffsetDateTime", offsetDateTime));
        assertThat(offsetDateTimeParser.nextToken(), is((byte) '"'));
        assertThat(offsetDateTimeParser.readOffsetDateTime(), is(offsetDateTime));

        ZonedDateTime zonedDateTime = ZonedDateTime.parse("2024-10-27T02:30+01:00[Europe/Prague]");
        JsonParser zonedParser = ObjectStartParser.create(typedReadProbe("readZonedDateTime", zonedDateTime));
        assertThat(zonedParser.nextToken(), is((byte) '"'));
        assertThat(zonedParser.readZonedDateTime(), is(zonedDateTime));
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
    void numericOffsetDigitsStayInsideTheTimestampSlice() {
        String timestamp = "2024-02-29T23:59:58-03:25:41";
        byte[] bytes = ("x\"" + timestamp + "\",7").getBytes(StandardCharsets.US_ASCII);
        var complete = JsonParser.create(bytes, 1, timestamp.length() + 2);
        assertThat(complete.readOffsetDateTime(), is(OffsetDateTime.parse(timestamp)));
        assertThat(complete.hasNext(), is(false));

        var withoutQuote = JsonParser.create(bytes, 1, timestamp.length() + 1);
        assertThrows(JsonException.class, withoutQuote::readOffsetDateTime);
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

    @Test
    void testOffsetDateTimeFractionWidthsMatchDefaultParsing() {
        String fraction = "123456789";
        for (int fractionLength = 0; fractionLength <= fraction.length(); fractionLength++) {
            String value = "2024-02-29T23:58:57"
                    + (fractionLength == 0 ? "" : "." + fraction.substring(0, fractionLength))
                    + 'Z';

            assertOffsetDateTimeMatchesDefaultParsing('"' + value + "\",0");
        }
    }

    @Test
    void testOffsetDateTimeOffsetFormsMatchDefaultParsing() {
        for (String time : new String[] {"14:30", "14:30:45"}) {
            for (String offset : new String[] {
                    "Z",
                    "+00:00",
                    "-00:00",
                    "+00:00:01",
                    "-00:00:01",
                    "+02:30",
                    "-02:30",
                    "+02:30:15",
                    "-02:30:15",
                    "+18:00",
                    "-18:00"}) {
                assertOffsetDateTimeMatchesDefaultParsing("\"2023-10-15T" + time + offset + "\",0");
            }
        }
    }

    @Test
    void testOffsetDateTimeFallbackFormsMatchDefaultParsing() {
        for (String json : new String[] {
                "\"+10000-01-01T00:00Z\",0",
                "\"-0001-01-01T00:00Z\",0",
                "\"2023-10-15t14:30:45z\",0",
                "\"2023-10-15T14:30:45+01\",0",
                "\"2023-10-15T14:30:45.0Z\",0",
                "\"\\u0032\\u0030\\u0032\\u0033-10-15T14:30:45Z\",0",
                "\"2023-10-15\\u005414:30:45Z\",0",
                "\"2023-10-15T14:30:45\\u005a\",0"}) {
            assertOffsetDateTimeMatchesDefaultParsing(json);
        }
    }

    @Test
    void testInvalidOffsetDateTimesMatchDefaultParsing() {
        for (String value : new String[] {
                "1900-02-29T00:00:00Z",
                "2023-00-01T00:00:00Z",
                "2023-01-00T00:00:00Z",
                "2023-01-01T24:00:00Z",
                "2023-01-01T00:60:00Z",
                "2023-01-01T00:00:60Z",
                "2023-01-01T00:00:00.Z",
                "2023-01-01T00:00:00.1234567890Z",
                "2023-01-01T00:00:00+19:00",
                "2023-01-01T00:00:00+18:00:01",
                "2023-01-01T00:00:00+00:60",
                "2023-01-01T00:00:00+00:00:60",
                "2023-01-01T00:00:00+0130"}) {
            assertOffsetDateTimeMatchesDefaultParsing('"' + value + "\",0");
        }
    }

    @Test
    void testMalformedOffsetDateTimesMatchDefaultParsing() {
        for (String json : new String[] {
                "null",
                "123",
                "\"2023-01-01T00:00:00\\q\"",
                "\"2023-01-01T00:00:00\\u12\"",
                "\"2023-01-01T00:00:00Z"}) {
            assertOffsetDateTimeMatchesDefaultParsing(json);
        }

        assertOffsetDateTimeMatchesDefaultParsing(new byte[] {'"', '2', '0', '2', '3', 0x1f, '"'}, 0, 7);
    }

    @Test
    void testOffsetDateTimeLogicalSlicesMatchDefaultParsing() {
        String json = "\"2023-10-15T14:30:45.123456789+02:30:15\",0";
        for (int prefixLength : new int[] {0, 1, 7, 8}) {
            byte[] bytes = ("x".repeat(prefixLength) + json + 'x').getBytes(StandardCharsets.UTF_8);

            assertOffsetDateTimeMatchesDefaultParsing(bytes, prefixLength, json.length());
            assertOffsetDateTimeMatchesDefaultParsing(bytes, prefixLength, json.indexOf(',') - 1);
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

    @Test
    void canonicalTypedReadsPreserveSlicesMarksAndFollowingTokens() {
        String uuid = "550e8400-e29b-41d4-a716-446655440000";
        String date = "2024-02-29";
        for (int padding = 0; padding < 16; padding++) {
            for (String value : new String[] {uuid, date}) {
                String json = '"' + value + "\",7";
                byte[] bytes = ("x".repeat(padding) + json + "unused").getBytes(StandardCharsets.UTF_8);
                JsonParser parser = JsonParser.create(bytes, padding, json.length());
                parser.mark();
                Object expected = value.equals(uuid) ? UUID.fromString(value) : LocalDate.parse(value);
                assertThat(value.equals(uuid) ? parser.readUuid() : parser.readLocalDate(), is(expected));
                parser.resetToMark();
                assertThat(value.equals(uuid) ? parser.readUuid() : parser.readLocalDate(), is(expected));
                assertThat(parser.nextToken(), is((byte) ','));
                parser.nextToken();
                assertThat(parser.readInt(), is(7));
                assertThat(parser.hasNext(), is(false));

                JsonParser truncated = JsonParser.create(bytes, padding, value.length() + 1);
                if (value.equals(uuid)) {
                    assertThrows(JsonException.class, truncated::readUuid);
                } else {
                    assertThrows(JsonException.class, truncated::readLocalDate);
                }
            }
        }
    }

    @Test
    void typedReadsPreserveValidationWithinCanonicalWidth() {
        for (String value : new String[] {"550e8400-e29b-41d4-a716-446655440000", "2024-02-29"}) {
            boolean uuid = value.length() == 36;
            Function<String, ?> conversion = uuid ? UUID::fromString : LocalDate::parse;
            Function<JsonParser, ?> read = uuid ? JsonParser::readUuid : JsonParser::readLocalDate;
            byte[] json = ('"' + value + "\",7").getBytes(StandardCharsets.UTF_8);
            for (int position = 1; position <= value.length(); position++) {
                for (byte replacement : new byte[] {0x1f, (byte) 0xff, '"', '\\', 'x'}) {
                    byte[] changed = json.clone();
                    changed[position] = replacement;
                    assertTypedReadMatchesStringConversion(changed, conversion, read);
                }
            }
        }
    }

    private static void assertTypedReadMatchesStringConversion(byte[] input,
                                                              Function<String, ?> conversion,
                                                              Function<JsonParser, ?> read) {
        JsonParser expectedParser = JsonParser.create(input);
        JsonParser actualParser = JsonParser.create(input);
        Object expected;
        try {
            expected = conversion.apply(expectedParser.readString());
        } catch (RuntimeException expectedException) {
            RuntimeException actualException = assertThrows(RuntimeException.class, () -> read.apply(actualParser));
            assertThat(actualException.getClass(), is((Object) expectedException.getClass()));
            assertThat(actualException.getMessage(), is(expectedException.getMessage()));
            assertParserPositionMatches(expectedParser, actualParser);
            return;
        }
        assertThat(read.apply(actualParser), is(expected));
        assertParserPositionMatches(expectedParser, actualParser);
    }

    private static void assertOffsetDateTimeMatchesDefaultParsing(String json) {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        assertOffsetDateTimeMatchesDefaultParsing(bytes, 0, bytes.length);
    }

    private static void assertOffsetDateTimeMatchesDefaultParsing(byte[] json, int start, int length) {
        JsonParser defaultParser = JsonParser.create(json, start, length);
        JsonParser optimizedParser = JsonParser.create(json, start, length);
        OffsetDateTime expected;
        try {
            expected = readOffsetDateTimeDefault(defaultParser);
        } catch (RuntimeException expectedException) {
            RuntimeException actualException = assertThrows(RuntimeException.class, optimizedParser::readOffsetDateTime);

            assertThat(actualException.getClass(), is((Object) expectedException.getClass()));
            assertThat(actualException.getMessage(), is(expectedException.getMessage()));
            assertParserPositionMatches(defaultParser, optimizedParser);
            return;
        }

        assertThat(optimizedParser.readOffsetDateTime(), is(expected));
        assertParserPositionMatches(defaultParser, optimizedParser);
        if (defaultParser.hasNext()) {
            assertThat(optimizedParser.nextToken(), is(defaultParser.nextToken()));
            assertParserPositionMatches(defaultParser, optimizedParser);
        }
    }

    private static OffsetDateTime readOffsetDateTimeDefault(JsonParser parser) {
        String value = parser.readString();
        if (value == null) {
            throw parser.createException("Offset date-time cannot be null");
        }
        return OffsetDateTime.parse(value);
    }

    private static void assertParserPositionMatches(JsonParser expected, JsonParser actual) {
        assertThat(actual.hasNext(), is(expected.hasNext()));
        byte expectedByte;
        try {
            expectedByte = expected.currentByte();
        } catch (RuntimeException expectedException) {
            RuntimeException actualException = assertThrows(RuntimeException.class, actual::currentByte);
            assertThat(actualException.getClass(), is((Object) expectedException.getClass()));
            return;
        }
        assertThat(actual.currentByte(), is(expectedByte));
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
