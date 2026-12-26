# Hashing rule test stub

V2 will route evidence digests, anchoring, hash chains, and Merkle hashing through `HashProvider`. The default is SHA-512. Legacy v1 SHA-256 evidence is verified as `legacy_sha256` and preserved as written. SHA-512/256 is a distinct algorithm. The EVM will receive only digests or roots for algorithms it cannot compute.

The rule test activates when V2 adds `cf_v2/hash_provider.py`. That sprint must replace the stub with checks for direct `hashlib` and web3 hash calls outside the provider. The frozen file manifest verifier uses SHA-256 for repository byte integrity.
