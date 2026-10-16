/*
 * Copyright (C) 2023 Dominik Schadow, dominikschadow@gmail.com
 *
 * This file is part of the Java Security project.
 */
package de.dominikschadow.javasecurity.symmetric;

import lombok.extern.slf4j.Slf4j;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/**
 * Symmetric encryption sample with plain Java. Loads the AES key from the sample keystore, encrypts and decrypts sample
 * text with it.
 * <p>
 * Uses Google Guava to hex the encrypted message as readable format.
 *
 * @author Dominik Schadow
 */
@Slf4j
public class AES {
    private static final String ALGORITHM = "AES/CBC/PKCS5Padding";
    private static final String KEY_ALGORITHM = "AES";
    private final SecureRandom random = new SecureRandom();

    public static void main(String[] args) {
        AES aes = new AES();
        aes.encrypt("Some secret message");
    }

    private byte[] encrypt(String initialText) {
        try {
            SecretKey key = KeyGenerator.getInstance(KEY_ALGORITHM).generateKey();
            byte[] iv = new byte[16];
            random.nextBytes(iv);
            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
            return cipher.doFinal(initialText.getBytes(StandardCharsets.UTF_8));
        } catch (Exception ex) {
            log.error(ex.getMessage(), ex);
            return new byte[0];
        }
    }
}
