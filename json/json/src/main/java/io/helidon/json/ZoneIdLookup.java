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

import java.nio.charset.StandardCharsets;
import java.time.ZoneId;
import java.time.zone.ZoneRulesProvider;

/**
 * Matches JSON zone IDs against the names registered when region parsing first runs.
 * Names registered later follow the ordinary JDK lookup.
 */
final class ZoneIdLookup {
    private ZoneIdLookup() {
    }

    static ZoneId resolve(byte[] input, int start, int length, int hash) {
        if (length == 2 && input[start] == 'U' && input[start + 1] == 'T') {
            return FixedZones.UT;
        }
        if (length == 3 && input[start] == 'U' && input[start + 1] == 'T' && input[start + 2] == 'C') {
            return FixedZones.UTC;
        }
        if (length == 3 && input[start] == 'G' && input[start + 1] == 'M' && input[start + 2] == 'T') {
            return FixedZones.GMT;
        }
        return RegionNames.resolve(input, start, length, hash);
    }

    private static final class RegionNames {
        private static final String[] NAMES;

        static {
            var ids = ZoneRulesProvider.getAvailableZoneIds();
            int capacity = Integer.highestOneBit(Math.max(1, ids.size())) << 2;
            NAMES = new String[capacity];
            for (String id : ids) {
                // The ISO formatter has its own grammar for prefixed offsets.
                if (id.startsWith("UT") || id.startsWith("GMT")) {
                    continue;
                }
                int slot = slot(id.hashCode());
                while (NAMES[slot] != null) {
                    slot = (slot + 1) & (capacity - 1);
                }
                NAMES[slot] = id;
            }
        }

        private RegionNames() {
        }

        private static ZoneId resolve(byte[] input, int start, int length, int hash) {
            int slot = slot(hash);
            String name;
            while ((name = NAMES[slot]) != null) {
                if (matches(name, input, start, length)) {
                    return ZoneId.of(name);
                }
                slot = (slot + 1) & (NAMES.length - 1);
            }
            String id = new String(input, start, length, StandardCharsets.US_ASCII);
            return id.startsWith("UT") || id.startsWith("GMT") ? null : ZoneId.of(id);
        }

        private static int slot(int hash) {
            return (hash ^ (hash >>> 16)) & (NAMES.length - 1);
        }

        private static boolean matches(String name, byte[] input, int start, int length) {
            if (length != name.length()) {
                return false;
            }
            for (int i = 0; i < length; i++) {
                if (name.charAt(i) != input[start + i]) {
                    return false;
                }
            }
            return true;
        }
    }

    // The JDK defines these exact IDs as fixed zero-offset zones independently of region providers.
    private static final class FixedZones {
        private static final ZoneId UT = ZoneId.of("UT");
        private static final ZoneId UTC = ZoneId.of("UTC");
        private static final ZoneId GMT = ZoneId.of("GMT");

        private FixedZones() {
        }
    }
}
