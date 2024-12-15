package com.crypticco.audit.chain;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

/** Serialized audit fact suitable for hashing into a deterministic chain. */
public final class AuditEvent {
  private final Instant occurredAtUtc;
  private final String actor;
  private final String action;
  private final byte[] payload;

  private AuditEvent(Instant occurredAtUtc, String actor, String action, byte[] payload) {
    this.occurredAtUtc = occurredAtUtc;
    this.actor = actor;
    this.action = action;
    this.payload = payload.clone();
  }

  public static AuditEvent create(
      Instant occurredAtUtc,
      String actor,
      String action,
      byte[] payload) {
    if (occurredAtUtc == null || actor == null || action == null || payload == null) {
      throw new IllegalArgumentException("event fields cannot be null");
    }
    if (actor.isBlank() || action.isBlank()) {
      throw new IllegalArgumentException("actor/action must contain content");
    }
    return new AuditEvent(occurredAtUtc, actor.trim(), action.trim(), payload);
  }

  public Instant occurredAtUtc() {
    return occurredAtUtc;
  }

  public String actor() {
    return actor;
  }

  public String action() {
    return action;
  }

  public byte[] payload() {
    return payload.clone();
  }

  /** Lowercase genesis anchor used as {@code prev} for first append operations. */
  public static String genesisHex(String ledgerId) {
    if (ledgerId == null || ledgerId.strip().isEmpty()) {
      throw new IllegalArgumentException("ledgerId required");
    }
    String prefix = "GENESIS|" + ledgerId.strip();
    return DigestUtil.sha256Hex(prefix.getBytes(StandardCharsets.UTF_8));
  }

  /** Mixed canonical record chaining prior hash fingerprints. */
  byte[] saltedCanonicalBytes(String previousHashHexLower) {
    if (previousHashHexLower == null || previousHashHexLower.isBlank()) {
      throw new IllegalArgumentException("previous hash hex required");
    }
    String prev = previousHashHexLower.strip().toLowerCase();
    String payloadShaHex = DigestUtil.sha256Hex(payload);
    String record =
        "A1|%s|%s|%s|%s|%s"
            .formatted(
                occurredAtUtc.toString(),
                escape(actor),
                escape(action),
                payloadShaHex,
                prev);
    return ("%s%n%s".formatted(prev, record)).getBytes(StandardCharsets.UTF_8);
  }

  private static String escape(String value) {
    return value.replace("\\", "\\\\").replace("|", "\\|");
  }
}
