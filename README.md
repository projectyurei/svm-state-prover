# svm-state-prover

A working Proof-of-Concept for a cryptographically-sound Merkle Tree state prover in Rust. This is used to cryptographically verify on-chain data for Protocol NAVI.

## How it Works (Code Overview)
- **Cryptographic Soundness:** Uses domain-separated hashing (H(0x00 || data) for leaves and H(0x01 || left || right) for internal nodes) to harden against second-preimage attacks.
- **Balanced Tree:** Leaf hashes are padded to the next power of two so the tree remains perfectly balanced for predictable proof paths.
- **`src/lib.rs`:** Implements `construct_tree` (padded tree builder), `generate_proof` (collects sibling hashes), and `verify_proof` (rebuilds the root using index-aware ordering).
- **`examples/demo.rs`:** Runnable demo that verifies a valid chunk, rejects tampered data, and rejects a proof checked against the wrong index.

## Copyright
(C) 2025 Project YUREI

## Links
- GitHub: https://github.com/projectyurei
- X (Twitter): https://x.com/yureiai
