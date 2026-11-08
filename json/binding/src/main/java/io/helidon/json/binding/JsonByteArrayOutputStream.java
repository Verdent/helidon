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

import java.io.ByteArrayOutputStream;

/**
 * Collects one binding result. The caller discards this stream after obtaining the result,
 * so a completely filled buffer can become the returned byte array without copying.
 */
final class JsonByteArrayOutputStream extends ByteArrayOutputStream {
    JsonByteArrayOutputStream() {
        super(0);
    }

    byte[] bytes() {
        return count == buf.length ? buf : toByteArray();
    }
}
