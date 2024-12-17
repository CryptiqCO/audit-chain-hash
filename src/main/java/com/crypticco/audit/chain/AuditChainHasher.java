package com.crypticco.audit.chain;

/** Sequential append-only chain digests for audit ledgers. */
public final class AuditChainHasher {
  private AuditChainHasher() {}

  public static String append(String previousHashHex, AuditEvent event) {
    return DigestUtil.sha256Hex(event.saltedCanonicalBytes(previousHashHex));
  }
}
