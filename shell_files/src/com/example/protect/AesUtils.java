package com.example.protect;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.SecureRandom;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class AesUtils {

    public static final byte[] MAGIC = "ASMF_AES1".getBytes();

    // AES 密钥
    public static final byte[] AES_KEY = "ApkShellAESKey16".getBytes();

    private static final String ALGORITHM = "AES/CBC/PKCS5Padding";
    private static final int BLOCK_SIZE = 16;
    private static final int MAGIC_LEN = MAGIC.length;        // 9
    private static final int HEADER_LEN = MAGIC_LEN + BLOCK_SIZE; // 25

    /**
     * 解密字节数组。
     *
     * @param encrypted 完整加密数据 (MAGIC + IV + CIPHERTEXT)
     * @return 解密后的明文
     */
    public static byte[] decrypt(byte[] encrypted) throws Exception {
        if (encrypted == null || encrypted.length < HEADER_LEN) {
            throw new IllegalArgumentException("encrypted data too short");
        }

        for (int i = 0; i < MAGIC_LEN; i++) {
            if (encrypted[i] != MAGIC[i]) {
                throw new IllegalArgumentException("unsupported encrypted data format");
            }
        }

        byte[] iv = new byte[BLOCK_SIZE];
        System.arraycopy(encrypted, MAGIC_LEN, iv, 0, BLOCK_SIZE);

        int cipherLen = encrypted.length - HEADER_LEN;
        byte[] ciphertext = new byte[cipherLen];
        System.arraycopy(encrypted, HEADER_LEN, ciphertext, 0, cipherLen);

        SecretKeySpec keySpec = new SecretKeySpec(AES_KEY, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);
        return cipher.doFinal(ciphertext);
    }

    /**
     * 从 InputStream 读取并解密（用于 assets 文件）。
     *
     * @param in 输入流
     * @return 解密后的明文
     */
    public static byte[] decrypt(InputStream in) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) {
            baos.write(buf, 0, n);
        }
        return decrypt(baos.toByteArray());
    }
}
