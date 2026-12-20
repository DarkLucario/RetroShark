package com.retroshark.app;

/** Hex address pattern with ? wildcards and an optional mask. Rust parses the pattern
 *  (native/logic-rs/src/address_filter.rs); matches stays here because it runs once per result
 *  row. AddressFilterJava keeps the Java version. */
final class AddressFilter {
    private final long mask;
    private final long target;
    private final boolean exclude;

    AddressFilter(String pattern, String explicitMask, boolean exclude) {
        long[] parsed = NativeLogic.addressFilter(pattern, explicitMask);
        mask = parsed[0]; target = parsed[1]; this.exclude = exclude;
    }

    boolean matches(long address) {
        return ((address & mask) == target) != exclude;
    }
}
