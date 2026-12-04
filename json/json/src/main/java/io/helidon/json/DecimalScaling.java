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

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;

/**
 * Conversion of compact, positive decimal coefficients which would lose precision before scaling.
 */
final class DecimalScaling {
    // With at most 18 coefficient digits, all normal binary32 values use powers within this range.
    static final int MAX_EXPONENT = 55;
    private static final int DOUBLE_FRACTION_BITS = Double.PRECISION - 1;
    private static final long[] MULTIPLIERS = new long[2 * MAX_EXPONENT + 1];
    private static final int[] EXPONENTS = new int[MULTIPLIERS.length];

    static {
        for (int e = -MAX_EXPONENT; e <= MAX_EXPONENT; e++) {
            BigInteger power = BigInteger.TEN.pow(Math.abs(e));
            int shift = e < 0 ? -power.bitLength() - 63 : power.bitLength() - 64;
            // Each unsigned multiplier is the floor of 10^e / 2^shift, with its top bit set.
            MULTIPLIERS[e + MAX_EXPONENT] = (e < 0 ? BigInteger.ONE.shiftLeft(-shift).divide(power)
                                                   : power.shiftRight(shift)).longValue();
            EXPONENTS[e + MAX_EXPONENT] = shift;
        }
    }

    private DecimalScaling() {
    }

    static float toFloat(long coefficient, int exponent, boolean negative, byte[] input, int start, int end) {
        int zeros = Long.numberOfLeadingZeros(coefficient);
        int index = exponent + MAX_EXPONENT;
        long high = Math.unsignedMultiplyHigh(coefficient << zeros, MULTIPLIERS[index]);
        // Round the normalized product directly to the 24 bits of a binary32 significand.
        int discarded = high < 0 ? 40 : 39;
        long midpoint = 1L << (discarded - 1);
        long remainder = high & ((1L << discarded) - 1);
        // The exact scaled high word is in [high, high + 2). Resolve ambiguous cases from the original text.
        if (remainder == midpoint || remainder == midpoint - 1) {
            return Float.parseFloat(new String(input, start, end - start, StandardCharsets.US_ASCII));
        }
        int significand = (int) (high >>> discarded) + (remainder > midpoint ? 1 : 0);
        int binaryExponent = EXPONENTS[index] + Long.SIZE - zeros + discarded;
        // Subnormal results need fewer significant bits. Let the JDK round them once from the original text.
        if (binaryExponent < Float.MIN_EXPONENT - 23) {
            return Float.parseFloat(new String(input, start, end - start, StandardCharsets.US_ASCII));
        }
        float value = Math.scalb((float) significand, binaryExponent);
        return negative ? -value : value;
    }

    static double toDouble(long coefficient, int exponent, boolean negative, byte[] input, int start, int end) {
        int zeros = Long.numberOfLeadingZeros(coefficient);
        int index = exponent + MAX_EXPONENT;
        long high = Math.unsignedMultiplyHigh(coefficient << zeros, MULTIPLIERS[index]);
        // Both factors are normalized. The high word has 63 or 64 significant bits; retain 53.
        int discarded = high < 0 ? 11 : 10;
        int midpoint = 1 << (discarded - 1);
        int remainder = (int) high & ((1 << discarded) - 1);
        // Truncating the multiplier and product puts the exact scaled high word in [high, high + 2).
        // If that interval touches the rounding midpoint, delegate ties and near-ties to the JDK.
        if (remainder == midpoint || remainder == midpoint - 1) {
            return Double.parseDouble(new String(input, start, end - start, StandardCharsets.US_ASCII));
        }
        long significand = (high >>> discarded) + (remainder > midpoint ? 1 : 0);
        int binaryExponent = EXPONENTS[index] + Long.SIZE - zeros + discarded;
        // The supported range yields normal doubles. Adding the fraction lets a rounding carry advance the exponent.
        long biasedExponent = binaryExponent + DOUBLE_FRACTION_BITS + Double.MAX_EXPONENT;
        long fraction = significand - (1L << DOUBLE_FRACTION_BITS);
        long bits = (biasedExponent << DOUBLE_FRACTION_BITS) + fraction;
        return Double.longBitsToDouble(negative ? bits | Long.MIN_VALUE : bits);
    }
}
