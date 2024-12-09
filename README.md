# audit-chain-hash

Deterministic tamper-evident **audit ledger hashing**: each append mixes a canonical UTF-8 line with the previous hash to build a sequential chain suitable for tooling agents and SOC evidence exports.

Maven project (`mvn -q verify`).
