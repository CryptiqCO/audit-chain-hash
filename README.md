# audit-chain-hash

Deterministic tamper-evident **audit ledger hashing**: each append mixes a canonical UTF-8 line with the previous hash to build a sequential chain suitable for tooling agents and SOC evidence exports.

## Build matrix

Maven + Java 21 LTS locally or in CI (`mvn -q verify`). The hashing core is JDK-only (`MessageDigest`), so supply-chain surface stays minimal.

## API sketch

```java
var genesis = AuditEvent.genesisHex("ledger-id");
var evt =
    AuditEvent.create(
        Instant.now(),
        "agent/main",
        "policy.apply",
        "scope=api".getBytes(StandardCharsets.UTF_8));
var rollup = AuditChainHasher.append(genesis, evt);
var fingerprints = LedgerVerifier.replay("ledger-id", List.of(evt));
```

Tamper-detection dashboards call `LedgerVerifier.matchesExpectedTail` with the SOC-provided fingerprint.

## Operational notes

- Chain format `A1` is version literal for forward migrations.
- Actors/actions escape `\` and `|` to keep parsers honest.
- This is integrity evidence, **not** a signed timestamp service—anchors still rely on clocks you trust upstream.
