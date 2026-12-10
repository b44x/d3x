package io.github.b44x.leakyvault;

import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/** Vault encryption, version 2: SHA-256 for the PIN, the cipher mode is still ECB. */
final class Crypto {
    private static final byte[] KEY = "0123456789abcdef".getBytes();

    private Crypto() {}

    static byte[] seal(byte[] plain) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY, "AES"));
        return cipher.doFinal(plain);
    }

    static byte[] pinHash(String pin) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(pin.getBytes("UTF-8"));
    }
}
