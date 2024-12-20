package com.crypticco.audit.chain;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

import org.junit.jupiter.api.Test;

class AuditChainLinkerTest {

  @Test
  void chainingKeepsFingerprintDeterministic() {
    String ledgerId = "agent-export-demo";
    String genesis = AuditEvent.genesisHex(ledgerId);

    AuditEvent evt1 =
        AuditEvent.create(
            Instant.parse("2024-12-18T20:41:52Z"),
            "agent/policy",
            "rotate.key",
            "scope=prod".getBytes(StandardCharsets.UTF_8));
    AuditEvent evt2 =
        AuditEvent.create(
            Instant.parse("2024-12-18T20:42:10Z"),
            "runner/main",
            "job.finish",
            "status=PASS".getBytes(StandardCharsets.UTF_8));

    String fingerprint1 = AuditChainHasher.append(genesis, evt1);
    String fingerprintReplay = AuditChainHasher.append(genesis, evt1);
    assertEquals(fingerprint1, fingerprintReplay);

    String rollup = AuditChainHasher.append(fingerprint1, evt2);
    List<String> replayed = LedgerVerifier.replay(ledgerId, Arrays.asList(evt1, evt2));
    assertEquals(replayed.getLast(), rollup);
  }
}
