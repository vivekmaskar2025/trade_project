package com.trade.gateway.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Objects;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.apache.commons.codec.binary.Base64;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.trade.gateway.exceptions.CryptoException;

import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;

@Slf4j
@Component
public class AESCryptoService {

	@Value("${crypto.aes.key}")
	private String aesKey;

	// "cbc" (default) or "gcm"
	@Value("${crypto.aes.mode:cbc}")
	private String mode;

	@Value("${crypto.aes.gcm.tag-length:128}")
	private int gcmTagLengthBits;

	private SecretKeySpec secretKey;

	@PostConstruct
	void init() {
		Objects.requireNonNull(aesKey, "crypto.aes.key must be provided");
		byte[] keyBytes = decodeKey(aesKey);
		if (!(keyBytes.length == 16 || keyBytes.length == 24 || keyBytes.length == 32)) {
			log.warn("AES key length is {} bytes — expected 16, 24 or 32 bytes. Provided string length: {}",
					keyBytes.length, aesKey.length());
		}
		secretKey = new SecretKeySpec(keyBytes, "AES");
		log.info("AESCryptoService initialized (mode={}, keyLen={})", mode, keyBytes.length);
	}

	private byte[] decodeKey(String configured) {
		if (configured.startsWith("base64:")) {
			String b64 = configured.substring("base64:".length());
			return Base64.decodeBase64(b64);
		} else {
			return configured.getBytes(StandardCharsets.UTF_8);
		}
	}

	private boolean isGcm() {
		return "gcm".equalsIgnoreCase(mode);
	}

	// Streaming cipher factories
	public Cipher createEncryptCipher() {
		try {
			if (isGcm()) {
				byte[] iv = new byte[12]; // GCM commonly uses 12 bytes
				new java.security.SecureRandom().nextBytes(iv);
				Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
				GCMParameterSpec spec = new GCMParameterSpec(gcmTagLengthBits, iv);
				cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec);
				return cipher;
			} else {
				byte[] iv = CryptoUtils.randomIV16();
				Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
				cipher.init(Cipher.ENCRYPT_MODE, secretKey, new IvParameterSpec(iv));
				return cipher;
			}
		} catch (GeneralSecurityException e) {
			log.error("Failed to create encrypt Cipher", e);
			throw new CryptoException("Failed to initialize encrypt cipher", e);
		}
	}

	public Cipher createDecryptCipher(byte[] iv) {
		try {
			if (isGcm()) {
				Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
				GCMParameterSpec spec = new GCMParameterSpec(gcmTagLengthBits, iv);
				cipher.init(Cipher.DECRYPT_MODE, secretKey, spec);
				return cipher;
			} else {
				Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
				cipher.init(Cipher.DECRYPT_MODE, secretKey, new IvParameterSpec(iv));
				return cipher;
			}
		} catch (GeneralSecurityException e) {
			log.error("Failed to create decrypt Cipher", e);
			throw new CryptoException("Failed to initialize decrypt cipher", e);
		}
	}

	// Byte[] APIs
	public byte[] encryptBytes(byte[] plain) {
		try {
			if (isGcm()) {
				byte[] iv = new byte[12];
				new java.security.SecureRandom().nextBytes(iv);
				Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
				GCMParameterSpec spec = new GCMParameterSpec(gcmTagLengthBits, iv);
				cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec);
				byte[] cipherBytes = cipher.doFinal(plain);
				return CryptoUtils.concat(iv, cipherBytes);
			} else {
				byte[] iv = CryptoUtils.randomIV16();
				Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
				cipher.init(Cipher.ENCRYPT_MODE, secretKey, new IvParameterSpec(iv));
				byte[] cipherBytes = cipher.doFinal(plain);
				return CryptoUtils.concat(iv, cipherBytes);
			}
		} catch (Exception e) {
			log.error("AES encryption failed", e);
			throw new CryptoException("Encryption failed", e);
		}
	}

	public byte[] decryptBytes(byte[] encryptedWithIv) {
		try {
			if (encryptedWithIv == null) {
				throw new IllegalArgumentException("encryptedWithIv is null");
			}
			if (isGcm()) {
				if (encryptedWithIv.length < 13)
					throw new IllegalArgumentException("Invalid encrypted payload (too short for GCM)");
				byte[] iv = Arrays.copyOfRange(encryptedWithIv, 0, 12);
				byte[] cipherText = Arrays.copyOfRange(encryptedWithIv, 12, encryptedWithIv.length);
				Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
				GCMParameterSpec spec = new GCMParameterSpec(gcmTagLengthBits, iv);
				cipher.init(Cipher.DECRYPT_MODE, secretKey, spec);
				return cipher.doFinal(cipherText);
			} else {
				if (encryptedWithIv.length < 17)
					throw new IllegalArgumentException("Invalid encrypted payload (too short)");
				byte[] iv = Arrays.copyOfRange(encryptedWithIv, 0, 16);
				byte[] cipherText = Arrays.copyOfRange(encryptedWithIv, 16, encryptedWithIv.length);
				Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
				cipher.init(Cipher.DECRYPT_MODE, secretKey, new IvParameterSpec(iv));
				return cipher.doFinal(cipherText);
			}
		} catch (Exception e) {
			log.error("AES decryption failed", e);
			throw new CryptoException("Invalid encrypted payload", e);
		}
	}

	// String APIs (Base64 transport)
	public String encrypt(String plain) {
		Objects.requireNonNull(plain, "plain must not be null");
		byte[] enc = encryptBytes(plain.getBytes(StandardCharsets.UTF_8));
		return Base64.encodeBase64String(enc);
	}

	public String decrypt(String encrypted) {
		Objects.requireNonNull(encrypted, "encrypted must not be null");
		try {
			String normalized = encrypted.trim();

			// '+' may be turned into space during URL/form encoding -> revert that common
			// mistake
			normalized = normalized.replace(' ', '+');

			// Support URL-safe base64 too
			normalized = normalized.replace('-', '+').replace('_', '/');

			int mod = normalized.length() % 4;
			if (mod != 0) {
				int padding = 4 - mod;
				StringBuilder sb = new StringBuilder(normalized);
				for (int i = 0; i < padding; i++)
					sb.append('=');
				normalized = sb.toString();
			}

			byte[] raw = Base64.decodeBase64(normalized);
			byte[] plain = decryptBytes(raw);
			return new String(plain, StandardCharsets.UTF_8);
		} catch (CryptoException ce) {
			throw ce;
		} catch (Exception e) {
			log.error("AES decryption failed", e);
			throw new CryptoException("Invalid encrypted payload", e);
		}
	}

	public static void main(String[] args) {
		
	}
}
