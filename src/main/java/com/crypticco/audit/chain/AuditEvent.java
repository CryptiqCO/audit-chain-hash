package com.crypticco.audit.chain;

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
}
