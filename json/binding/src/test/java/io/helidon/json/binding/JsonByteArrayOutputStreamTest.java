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

package io.helidon.json.binding;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class JsonByteArrayOutputStreamTest {
    @Test
    void reservationDoesNotWriteBytes() {
        for (int additionalBytes : new int[] {0, 1, 1023, 1024, 1025, 65536}) {
            JsonByteArrayOutputStream stream = new JsonByteArrayOutputStream();
            stream.reserve(additionalBytes);
            assertThat(stream.bytes(), is(new byte[0]));
            byte[] prefix = "prefix-é".getBytes(StandardCharsets.UTF_8);
            stream.write(prefix, 0, prefix.length);
            stream.reserve(additionalBytes);
            assertThat(stream.bytes(), is(prefix));
            byte[] suffix = "-suffix-東京".getBytes(StandardCharsets.UTF_8);
            stream.write(suffix, 0, suffix.length);
            assertThat(stream.bytes(), is("prefix-é-suffix-東京".getBytes(StandardCharsets.UTF_8)));
            assertThat(stream.string(), is("prefix-é-suffix-東京"));
        }
    }

    @Test
    void preservesReturnedBytesAcrossReservationAndLaterWrites() {
        JsonByteArrayOutputStream stream = new JsonByteArrayOutputStream();
        byte[] prefix = "prefix".getBytes(StandardCharsets.UTF_8);
        stream.write(prefix, 0, prefix.length);
        byte[] retained = stream.bytes();
        stream.reserve(8192);
        stream.write('!');
        assertThat(retained, is(prefix));
        assertThat(stream.bytes(), is("prefix!".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void rejectsNegativeReservationWithoutChangingOutput() {
        JsonByteArrayOutputStream stream = new JsonByteArrayOutputStream();
        stream.write('x');
        assertThrows(IllegalArgumentException.class, () -> stream.reserve(-1));
        assertThat(stream.bytes(), is(new byte[] {'x'}));
        stream.write('y');
        assertThat(stream.bytes(), is(new byte[] {'x', 'y'}));
    }

    @Test
    void rejectsReservationOverflowWithoutChangingOutput() {
        JsonByteArrayOutputStream stream = new JsonByteArrayOutputStream();
        stream.write('x');
        assertThrows(OutOfMemoryError.class, () -> stream.reserve(Integer.MAX_VALUE));
        assertThat(stream.bytes(), is(new byte[] {'x'}));
        stream.write('y');
        assertThat(stream.bytes(), is(new byte[] {'x', 'y'}));
    }
}
