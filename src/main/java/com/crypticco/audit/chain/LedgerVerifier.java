package com.crypticco.audit.chain;

import java.util.ArrayList;
import java.util.List;

/** Replays deterministic chain steps for verification dashboards. */
public final class LedgerVerifier {
  private LedgerVerifier() {}

  public static List<String> replay(String ledgerId, List<AuditEvent> orderedEvents) {
    if (orderedEvents.isEmpty()) {
      throw new IllegalArgumentException("replay requires audit events");
    }
    List<String> rollups = new ArrayList<>();
    String rolling = AuditEvent.genesisHex(ledgerId);
    for (AuditEvent evt : orderedEvents) {
      rolling = AuditChainHasher.append(rolling, evt);
      rollups.add(rolling);
    }
    return rollups;
  }

  public static boolean matchesExpectedTail(
      String ledgerId,
      List<AuditEvent> orderedEvents,
      String expectedTailFingerprint) {
    String tail = AuditEvent.genesisHex(ledgerId);
    for (AuditEvent evt : orderedEvents) {
      tail = AuditChainHasher.append(tail, evt);
    }
    return tail.equalsIgnoreCase(expectedTailFingerprint.strip());
  }
}
