use sha256::digest;

/// A Merkle proof containing all sibling hashes along the authentication path.
#[derive(Debug, Clone)]
pub struct MerkleProof {
    pub siblings: Vec<[u8; 32]>,
}

/// A Merkle tree storing every level for straightforward proof generation.
#[derive(Debug, Clone)]
pub struct MerkleTree {
    pub root: [u8; 32],
    pub nodes: Vec<Vec<[u8; 32]>>,
}

/// Hash a leaf with domain separation: H(0x00 || data).
pub fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut buffer = Vec::with_capacity(1 + data.len());
    buffer.push(0x00);
    buffer.extend_from_slice(data);
    digest_to_bytes(&buffer)
}

/// Hash an internal node with domain separation: H(0x01 || left || right).
fn hash_internal(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buffer = Vec::with_capacity(1 + 32 + 32);
    buffer.push(0x01);
    buffer.extend_from_slice(left);
    buffer.extend_from_slice(right);
    digest_to_bytes(&buffer)
}

fn digest_to_bytes(data: &[u8]) -> [u8; 32] {
    hex_to_bytes(&digest(data))
}

fn hex_to_bytes(hex: &str) -> [u8; 32] {
    assert_eq!(hex.len(), 64, "sha256 digest must be 64 hex characters");
    let mut bytes = [0u8; 32];
    let raw = hex.as_bytes();
    for i in 0..32 {
        let high = hex_nibble(raw[2 * i]);
        let low = hex_nibble(raw[2 * i + 1]);
        bytes[i] = (high << 4) | low;
    }
    bytes
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("invalid hex character"),
    }
}

/// Construct a padded, balanced Merkle tree from arbitrary data chunks.
pub fn construct_tree(data_chunks: &[Vec<u8>]) -> MerkleTree {
    assert!(!data_chunks.is_empty(), "data_chunks must not be empty");

    let mut leaves: Vec<[u8; 32]> = data_chunks.iter().map(|chunk| hash_leaf(chunk)).collect();
    pad_leaves(&mut leaves);

    let mut nodes = Vec::new();
    nodes.push(leaves.clone());

    let mut current_level = leaves;
    while current_level.len() > 1 {
        debug_assert!(
            current_level.len() % 2 == 0,
            "level must be even after padding"
        );
        let mut next_level = Vec::with_capacity(current_level.len() / 2);
        for pair in current_level.chunks(2) {
            let left = &pair[0];
            let right = &pair[1];
            next_level.push(hash_internal(left, right));
        }
        nodes.push(next_level.clone());
        current_level = next_level;
    }

    let root = nodes.last().expect("tree must have at least one level")[0];
    MerkleTree { root, nodes }
}

fn pad_leaves(leaves: &mut Vec<[u8; 32]>) {
    let target_size = leaves.len().next_power_of_two();
    if target_size == leaves.len() {
        return;
    }
    let last = *leaves.last().expect("leaves cannot be empty");
    while leaves.len() < target_size {
        leaves.push(last);
    }
}

/// Generate a Merkle proof for the leaf at `leaf_index`.
pub fn generate_proof(tree: &MerkleTree, mut leaf_index: usize) -> MerkleProof {
    assert!(!tree.nodes.is_empty(), "tree must contain nodes");
    assert!(leaf_index < tree.nodes[0].len(), "leaf_index out of bounds");

    let mut siblings = Vec::with_capacity(tree.nodes.len().saturating_sub(1));
    for level in 0..tree.nodes.len() - 1 {
        let layer = &tree.nodes[level];
        let sibling_index = if leaf_index % 2 == 0 {
            if leaf_index + 1 < layer.len() {
                leaf_index + 1
            } else {
                leaf_index
            }
        } else {
            leaf_index - 1
        };

        siblings.push(layer[sibling_index]);
        leaf_index /= 2;
    }

    MerkleProof { siblings }
}

/// Verify a Merkle proof against a known root hash.
pub fn verify_proof(
    root: &[u8; 32],
    proof: &MerkleProof,
    leaf_hash: &[u8; 32],
    mut leaf_index: usize,
) -> bool {
    let mut current_hash = *leaf_hash;

    for sibling in &proof.siblings {
        if leaf_index % 2 == 0 {
            current_hash = hash_internal(&current_hash, sibling);
        } else {
            current_hash = hash_internal(sibling, &current_hash);
        }
        leaf_index /= 2;
    }

    &current_hash == root
}
