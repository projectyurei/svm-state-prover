use svm_state_prover::{construct_tree, generate_proof, hash_leaf, verify_proof};

fn main() {
    let dataset = vec![b"data_1".to_vec(), b"data_2".to_vec(), b"yurei".to_vec()];

    let tree = construct_tree(&dataset);
    println!("Merkle Root: {}", to_hex(&tree.root));

    let index_to_prove = 2;
    let leaf_to_prove = hash_leaf(b"yurei");
    let proof = generate_proof(&tree, index_to_prove);

    let is_valid = verify_proof(&tree.root, &proof, &leaf_to_prove, index_to_prove);
    println!(
        "SUCCESS: Proof for 'yurei' (index 2) verified: {}",
        is_valid
    );

    let tampered_leaf = hash_leaf(b"tampered_data");
    let is_tampered_valid = verify_proof(&tree.root, &proof, &tampered_leaf, index_to_prove);
    println!(
        "SUCCESS (Negative Test): Proof with tampered data verified: {}",
        is_tampered_valid
    );

    let is_wrong_index_valid = verify_proof(&tree.root, &proof, &leaf_to_prove, 1);
    println!(
        "SUCCESS (Negative Test): Proof with wrong index verified: {}",
        is_wrong_index_valid
    );
}

fn to_hex(bytes: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write;
        write!(&mut hex, "{:02x}", byte).expect("writing to string");
    }
    hex
}
