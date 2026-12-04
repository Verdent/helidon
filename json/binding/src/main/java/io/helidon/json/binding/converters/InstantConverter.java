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

package io.helidon.json.binding.converters;

import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;

import io.helidon.common.GenericType;
import io.helidon.common.Weight;
import io.helidon.common.Weighted;
import io.helidon.json.JsonGenerator;
import io.helidon.json.JsonParser;
import io.helidon.json.binding.JsonConverter;
import io.helidon.service.registry.Service;

@Service.Singleton
@Weight(Weighted.DEFAULT_WEIGHT - 10)
class InstantConverter implements JsonConverter<Instant> {

    private static final int[] POWERS_OF_TEN = {1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000};
    private static final GenericType<Instant> TYPE = GenericType.create(Instant.class);

    @Override
    public void serialize(JsonGenerator generator, Instant instance, boolean writeNulls) {
        generator.write(instance.toString());
    }

    @Override
    public boolean isMapKeySerializer() {
        return true;
    }

    @Override
    public String serializeAsMapKey(Instant instance) {
        return instance.toString();
    }

    @Override
    public Instant deserialize(JsonParser parser) {
        if (parser.currentByte() == '"') {
            String value = parser.readString();
            try {
                Instant instant = canonicalUtc(value);
                if (instant == null) {
                    instant = canonicalOffset(value);
                }
                return instant == null ? Instant.parse(value) : instant;
            } catch (DateTimeParseException e) {
                throw parser.createException("Invalid Instant value", e);
            }
        }
        long value = parser.readLong();
        return Instant.ofEpochMilli(value);
    }

    @Override
    public GenericType<Instant> type() {
        return TYPE;
    }


    private static Instant canonicalUtc(String value) {
        int length = value.length();
        if ((length != 20 && (length < 22 || length > 30))
                || value.charAt(length - 1) != 'Z') {
            return null;
        }
        return canonicalFields(value, length, 0);
    }

    private static Instant canonicalOffset(String value) {
        int length = value.length();
        if (length != 25 && (length < 27 || length > 35)) {
            return null;
        }
        int suffix = length - 6;
        char sign = value.charAt(suffix);
        if ((sign != '+' && sign != '-') || value.charAt(suffix + 3) != ':') {
            return null;
        }
        int hours = twoDigits(value, suffix + 1);
        int minutes = twoDigits(value, suffix + 4);
        if (hours < 0 || hours > 18 || minutes < 0 || minutes > 59 || (hours == 18 && minutes != 0)) {
            return null;
        }
        int seconds = hours * 3600 + minutes * 60;
        return canonicalFields(value, suffix + 1, sign == '-' ? -seconds : seconds);
    }

    private static Instant canonicalFields(String value, int length, int offsetSeconds) {
        if (value.charAt(4) != '-' || value.charAt(7) != '-' || value.charAt(10) != 'T'
                || value.charAt(13) != ':' || value.charAt(16) != ':') {
            return null;
        }
        int century = twoDigits(value, 0);
        int year = twoDigits(value, 2);
        int month = twoDigits(value, 5);
        int dayOfMonth = twoDigits(value, 8);
        int hour = twoDigits(value, 11);
        int minute = twoDigits(value, 14);
        int second = twoDigits(value, 17);
        if ((century | year | month | dayOfMonth | hour | minute | second) < 0) {
            return null;
        }
        int nanos = 0;
        if (length > 20) {
            if (value.charAt(19) != '.') {
                return null;
            }
            for (int i = 20; i < length - 1; i++) {
                int digit = value.charAt(i) - '0';
                if (digit < 0 || digit > 9) {
                    return null;
                }
                nanos = nanos * 10 + digit;
            }
            // A 30-character UTC timestamp carries all nine fractional digits.
            nanos *= POWERS_OF_TEN[30 - length];
        }
        if (hour > 23 || minute > 59 || second > 59) {
            return null;
        }
        try {
            long day = LocalDate.of(century * 100 + year, month, dayOfMonth).toEpochDay();
            long seconds = day * 86_400 + hour * 3600 + minute * 60 + second - offsetSeconds;
            return Instant.ofEpochSecond(seconds, nanos);
        } catch (DateTimeException _) {
            // Let the ISO parser report invalid calendar dates.
            return null;
        }
    }

    private static int twoDigits(String value, int offset) {
        int first = value.charAt(offset) - '0';
        int second = value.charAt(offset + 1) - '0';
        return first < 0 || first > 9 || second < 0 || second > 9 ? -1 : first * 10 + second;
    }

}
