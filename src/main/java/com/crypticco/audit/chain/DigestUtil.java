package com.crypticco.audit.chain;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/** Internal SHA-256 helpers with stable lowercase hex serialization. */
final class DigestUtil {
  private DigestUtil() {}

  static byte[] sha256(byte[] input) {
    MessageDigest digest;
    try {
      digest = MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 not available", e);
    }
    return digest.digest(input);
  }

  static String hexLower(byte[] digest) {
    return HexFormat.of().formatHex(digest);
  }

  static String sha256Hex(byte[] input) {
    return hexLower(sha256(input));
  }
}
