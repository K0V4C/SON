use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey, EncodeRsaPrivateKey, EncodeRsaPublicKey};
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub trait Snapshot {
    fn take_snapshot(&self);

    fn write_to_file(&self, file_path: String);
}

// Serializable snapshot data structures

#[derive(Serialize, Deserialize)]
pub struct NodeSnapshot {
    pub id: u32,
    pub leader: bool,
    pub is_faulty: bool,
    pub delay: u64,
    pub total_nodes: usize,
    pub faulty_node_count: usize,
    pub original_message: String,
    pub private_key_pem: Option<String>,
    pub public_keys_pem: HashMap<u32, String>,
    pub pending_node_messages: HashMap<u32, Vec<String>>,
}

#[derive(Serialize, Deserialize)]
pub struct AuthServiceSnapshot {
    pub public_key_map_pem: HashMap<u32, String>,
    pub private_key_map_pem: HashMap<u32, String>,
}

#[derive(Serialize, Deserialize)]
pub struct SimulationSnapshot {
    pub total_nodes: usize,
    pub faulty_node_count: usize,
    pub leader_id: u32,
    pub faulty_source: bool,
    pub original_message: String,
    pub node_files: Vec<String>,
    pub auth_service_file: String,
}

// RSA PEM helpers

pub fn private_key_to_pem(key: &RsaPrivateKey) -> String {
    key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .expect("Failed to encode private key")
        .to_string()
}

pub fn private_key_from_pem(pem: &str) -> RsaPrivateKey {
    RsaPrivateKey::from_pkcs1_pem(pem).expect("Failed to decode private key")
}

pub fn public_key_to_pem(key: &RsaPublicKey) -> String {
    key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .expect("Failed to encode public key")
}

pub fn public_key_from_pem(pem: &str) -> RsaPublicKey {
    RsaPublicKey::from_pkcs1_pem(pem).expect("Failed to decode public key")
}
