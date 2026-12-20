package com.retroshark.app;

final class AddressFilterJava {
    private final long mask;
    private final long target;
    private final boolean exclude;

    AddressFilterJava(String pattern, String explicitMask, boolean exclude) {
        pattern = pattern.trim().replaceFirst("(?i)^0x", "");
        if (pattern.isEmpty() || pattern.length() > 16) throw new IllegalArgumentException("Use 1–16 hex digits or ? characters.");
        long value = 0, impliedMask = 0;
        for (char digit : pattern.toCharArray()) {
            value <<= 4; impliedMask <<= 4;
            if (digit == '?') continue;
            int hex = Character.digit(digit, 16);
            if (hex < 0) throw new IllegalArgumentException("Use hex digits or ? characters.");
            value |= hex; impliedMask |= 15;
        }
        explicitMask = explicitMask.trim().replaceFirst("(?i)^0x", "");
        long explicit = explicitMask.isEmpty() ? -1L : Long.parseUnsignedLong(explicitMask, 16);
        mask = impliedMask & explicit; target = value & mask; this.exclude = exclude;
    }

    boolean matches(long address) {
        return ((address & mask) == target) != exclude;
    }
}
