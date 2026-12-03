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

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import io.helidon.common.GenericType;
import io.helidon.json.JsonParser;
import io.helidon.json.binding.JsonBinding;
import io.helidon.json.binding.JsonBindingConfigurator;
import io.helidon.json.binding.JsonBindingFactory;
import io.helidon.json.binding.JsonDeserializer;
import io.helidon.json.binding.JsonSerializer;

import org.junit.jupiter.api.Test;

import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

class FactoryDecoderPublicationTest {
    @Test
    void otherThreadsCannotUseNestedDecoderUntilTheWholeCycleIsReady() throws Exception {
        Factory factory = new Factory(false, true);
        JsonBinding binding = JsonBinding.builder().addBindingFactories(List.of(factory)).build();
        var integers = new GenericType<List<Integer>>() { };
        assertThat(binding.deserialize("[1]", integers), is(List.of(1)));
        var entered = new CountDownLatch(1);
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            Future<First> first = executor.submit(() -> binding.deserialize("7", First.class));
            try {
                assertThat(factory.nestedReady.await(10, TimeUnit.SECONDS), is(true));
                // The in-progress cycle must not stall a fully configured, unrelated generic decoder.
                var warm = executor.submit(() -> binding.deserialize("[2]", integers));
                assertThat(warm.get(2, TimeUnit.SECONDS), is(List.of(2)));
                Future<Second> second = executor.submit(() -> {
                    entered.countDown();
                    return binding.deserialize("8", GenericType.create(Second.class));
                });
                assertThat(entered.await(10, TimeUnit.SECONDS), is(true));
                assertThrows(TimeoutException.class, () -> second.get(100, TimeUnit.MILLISECONDS));
                factory.finish.countDown();
                assertThat(second.get(10, TimeUnit.SECONDS), is(new Second(8)));
            } finally {
                factory.finish.countDown();
            }
            assertThat(first.get(10, TimeUnit.SECONDS), is(new First(7)));
        }
        assertThat(factory.created.get(), is(2));
    }

    @Test
    void failedGraphIsDiscardedAndClassAndGenericTokensShareTheRetry() {
        Factory factory = new Factory(true, false);
        JsonBinding binding = JsonBinding.builder().addBindingFactories(List.of(factory)).build();
        assertThrows(IllegalStateException.class, () -> binding.deserialize("1", GenericType.create(First.class)));
        assertThat(binding.deserialize("2", First.class), is(new First(2)));
        assertThat(binding.deserialize("3", GenericType.create(Second.class)), is(new Second(3)));
        assertThat(binding.deserialize("4", GenericType.create(First.class)), is(new First(4)));
        assertThat(factory.created.get(), is(4));
    }

    @Test
    void configuredParameterizedDecoderWinsForEquivalentTokens() {
        var strings = new GenericType<List<String>>() { };
        var binding = JsonBinding.builder().addDeserializer(new JsonDeserializer<List<String>>() {
            @Override
            public GenericType<List<String>> type() {
                return strings;
            }

            @Override
            public List<String> deserialize(JsonParser parser) {
                parser.skip();
                return List.of("configured");
            }

            @Override
            public List<String> deserializeNull() {
                return List.of("configured-null");
            }
        }).build();
        var equivalent = new GenericType<List<String>>() { };
        assertThat(binding.deserialize("[\"wire\"]", equivalent), is(List.of("configured")));
        assertThat(binding.deserialize("null", equivalent), is(List.of("configured-null")));
        assertThat(binding.deserialize("[7]", new GenericType<List<Integer>>() { }), is(List.of(7)));
    }

    @Test
    void simultaneousGenericListRootsStayDistinct() throws Exception {
        var binding = JsonBinding.create();
        var strings = new GenericType<List<String>>() { };
        var ints = new GenericType<List<Integer>>() { };
        int workers = 32;
        var ready = new CountDownLatch(workers);
        var start = new CountDownLatch(1);
        var futures = new ArrayList<Future<Void>>();
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            try {
                for (int i = 0; i < workers; i++) {
                    futures.add(executor.submit(() -> {
                        ready.countDown();
                        start.await();
                        for (int j = 0; j < 500; j++) {
                            assertThat(binding.deserialize("[\"s\"]", strings), is(List.of("s")));
                            assertThat(binding.deserialize("[7]", ints), is(List.of(7)));
                        }
                        return null;
                    }));
                }
                assertThat(ready.await(10, TimeUnit.SECONDS), is(true));
            } finally {
                start.countDown();
            }
            for (Future<Void> result : futures) {
                result.get(20, TimeUnit.SECONDS);
            }
        }
    }

    private interface Value {
    }

    private record First(int n) implements Value {
    }

    private record Second(int n) implements Value {
    }

    private static final class Factory implements JsonBindingFactory<Value> {
        private final CountDownLatch nestedReady = new CountDownLatch(1);
        private final CountDownLatch finish;
        private final AtomicBoolean fail;
        private final AtomicInteger created = new AtomicInteger();

        private Factory(boolean fail, boolean pause) {
            this.fail = new AtomicBoolean(fail);
            this.finish = new CountDownLatch(pause ? 1 : 0);
        }

        @Override
        public Set<Class<?>> supportedTypes() {
            return Set.of(First.class, Second.class);
        }

        @Override
        public JsonDeserializer<Value> createDeserializer(Class<? extends Value> type) {
            created.incrementAndGet();
            return new Decoder(type == First.class);
        }

        @Override
        public JsonDeserializer<Value> createDeserializer(GenericType<? extends Value> type) {
            return createDeserializer(type.rawType().asSubclass(Value.class));
        }

        @Override
        public JsonSerializer<Value> createSerializer(Class<? extends Value> type) {
            throw new UnsupportedOperationException();
        }

        @Override
        public JsonSerializer<Value> createSerializer(GenericType<? extends Value> type) {
            throw new UnsupportedOperationException();
        }

        private final class Decoder implements JsonDeserializer<Value> {
            private final boolean first;
            private boolean configured;
            private Decoder peer;

            private Decoder(boolean first) {
                this.first = first;
            }

            @Override
            public GenericType<Value> type() {
                return GenericType.create(Value.class);
            }

            @Override
            public void configure(JsonBindingConfigurator configurator) {
                JsonDeserializer<?> other = first ? configurator.deserializer(Second.class)
                        : configurator.deserializer(First.class);
                peer = (Decoder) other;
                if (first) {
                    nestedReady.countDown();
                    try {
                        if (!finish.await(10, TimeUnit.SECONDS)) {
                            throw new IllegalStateException("Test configuration timed out");
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new IllegalStateException(e);
                    }
                    if (fail.getAndSet(false)) {
                        throw new IllegalStateException("Test configuration failed");
                    }
                }
                configured = true;
            }

            @Override
            public Value deserialize(JsonParser parser) {
                if (!configured || !peer.configured) {
                    throw new IllegalStateException("Decoder graph was not ready");
                }
                return first ? new First(parser.readInt()) : new Second(parser.readInt());
            }
        }
    }
}
