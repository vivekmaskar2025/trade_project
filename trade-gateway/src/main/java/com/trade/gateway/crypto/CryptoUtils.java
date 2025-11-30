package com.trade.gateway.crypto;

import java.security.SecureRandom;

public final class CryptoUtils {

    private static final SecureRandom RANDOM = new SecureRandom();

    private CryptoUtils() { /* no instantiation */ }

    public static byte[] randomIV16() {
        byte[] iv = new byte[16];
        RANDOM.nextBytes(iv);
        return iv;
    }

    public static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
