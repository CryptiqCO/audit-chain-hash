package com.crypticco.audit.chain;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class LedgerTamperTest {

  @Test
  void modifiedPayloadFailsExpectedTailEquality() {
    String ledgerId = "soc-queue";
    String genesis = AuditEvent.genesisHex(ledgerId);
    AuditEvent evt =
        AuditEvent.create(
            Instant.parse("2024-12-19T07:41:07Z"),
            "dispatcher",
            "enqueue",
            "job=1337".getBytes(StandardCharsets.UTF_8));
    AuditEvent mutated =
        AuditEvent.create(
            Instant.parse("2024-12-19T07:41:07Z"),
            "dispatcher",
            "enqueue",
            "job=9999".getBytes(StandardCharsets.UTF_8));

    String benign = AuditChainHasher.append(genesis, evt);

    boolean matches =
        LedgerVerifier.matchesExpectedTail(ledgerId, java.util.List.of(mutated), benign);
    assertFalse(matches);

    boolean selfConsistent =
        LedgerVerifier.matchesExpectedTail(
            ledgerId, java.util.List.of(mutated), AuditChainHasher.append(genesis, mutated));
    assertTrue(selfConsistent);
  }
}
