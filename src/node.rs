use crate::auth_service::{AuthCommand, AuthResponse};
use crate::simulation::SimulationCommands;
use crate::snapshot::{NodeSnapshot, Snapshot, private_key_to_pem, public_key_to_pem};
use crate::{log_info, log_warn};
use rand::Rng;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs1v15::VerifyingKey;
use rsa::signature::{SignatureEncoding, Signer, Verifier};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use std::collections::HashMap;
use std::panic;
use std::sync::mpsc::TryRecvError;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};

pub const DEFAULT_MESSAGE: &str = "DEFAULT MESSAGE";

#[derive(Default)]
pub struct Node {
    id: u32,
    pub leader: bool,
    pub is_faulty: bool,
    pub delay: u64,
    pub total_nodes: usize,
    pub faulty_node_count: usize,
    pub original_message: String,
    private_key: Option<RsaPrivateKey>,
    public_keys: HashMap<u32, RsaPublicKey>,

    rx_channels: HashMap<u32, Receiver<String>>,
    tx_channels: HashMap<u32, Sender<String>>,

    simulation_channel_rx: Option<Receiver<SimulationCommands>>,
    simulation_channel_tx: Option<Sender<SimulationCommands>>,

    auth_channel_rx: Option<Receiver<AuthResponse>>,
    auth_channel_tx: Option<Sender<AuthCommand>>,

    pub decision_lock: Option<Arc<Mutex<()>>>,

    /// This is only used during rehydration and every node has to send these messages before proceeding further with simulaiton
    pub fill_the_node_channels: HashMap<u32, String>,
    pub fill_the_ath_channels: Vec<AuthCommand>,
    pub fill_the_sim_channels: Vec<SimulationCommands>,
}

impl Node {
    /// Create a new node with set id
    pub fn new(_id: u32) -> Self {
        Node {
            id: _id,
            ..Default::default()
        }
    }

    pub fn set_send_channel(&mut self, tx: Sender<String>, reciever_id: u32) {
        self.tx_channels.insert(reciever_id, tx);
    }

    pub fn set_rec_channel(&mut self, rx: Receiver<String>, sender_id: u32) {
        self.rx_channels.insert(sender_id, rx);
    }

    pub fn set_auth_channel_rx(&mut self, rx: Receiver<AuthResponse>) {
        self.auth_channel_rx = Some(rx);
    }

    pub fn set_auth_channel_tx(&mut self, tx: Sender<AuthCommand>) {
        self.auth_channel_tx = Some(tx);
    }

    pub fn set_sim_channel_rx(&mut self, rx: Receiver<SimulationCommands>) {
        self.simulation_channel_rx = Some(rx);
    }

    pub fn set_sim_channel_tx(&mut self, tx: Sender<SimulationCommands>) {
        self.simulation_channel_tx = Some(tx);
    }

    pub fn get_id(&self) -> u32 {
        self.id
    }

    pub fn get_tx_channel(&self, receiver_id: &u32) -> Option<&Sender<String>> {
        self.tx_channels.get(receiver_id)
    }

    pub fn set_private_key(&mut self, key: RsaPrivateKey) {
        self.private_key = Some(key);
    }

    pub fn set_public_key(&mut self, id: u32, key: RsaPublicKey) {
        self.public_keys.insert(id, key);
    }

    /// Sign data with this node's private key, returns hex-encoded signature
    fn sign_data(&self, data: &[u8]) -> String {
        let private_key = self.private_key.as_ref().expect("No private key");
        let signing_key = SigningKey::<Sha256>::new(private_key.clone());
        let signature = signing_key.sign(data);
        Self::bytes_to_hex(&signature.to_bytes())
    }

    /// Verify a signature against data using a node's public key
    fn verify_signature(&self, signer_id: u32, data: &[u8], sig_hex: &str) -> bool {
        if let Some(pub_key) = self.public_keys.get(&signer_id) {
            let verifying_key = VerifyingKey::<Sha256>::new(pub_key.clone());
            let sig_bytes = Self::hex_to_bytes(sig_hex);
            match rsa::pkcs1v15::Signature::try_from(sig_bytes.as_slice()) {
                Ok(signature) => verifying_key.verify(data, &signature).is_ok(),
                Err(_) => false,
            }
        } else {
            false
        }
    }

    fn send_msg(&self, id: u32, msg: String) {
        if let Some(sender) = self.tx_channels.get(&id) {
            sender.send(msg).unwrap();
        } else {
            panic!("There is no send channel!");
        }
    }

    fn get_msg(&self, id: u32) -> Option<String> {
        if let Some(receiver) = self.rx_channels.get(&id) {
            match receiver.try_recv() {
                Ok(msg) => Some(msg),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => None,
            }
        } else {
            panic!("Failed to recieve a message!");
        }
    }

    /// Encode bytes as hex string
    fn bytes_to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    /// Decode hex string to bytes
    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Parse message format: "value:::sig1:::sig2@#@S:R1"
    /// Returns (body_part, path)
    /// body_part = "value:::sig1:::sig2"
    fn parse_message(msg: &str) -> (&str, &str) {
        let parts: Vec<&str> = msg.splitn(2, "@#@").collect();
        (parts[0], parts[1])
    }

    /// Split body into value and list of signatures
    /// "value:::sig1:::sig2" -> ("value", ["sig1", "sig2"])
    fn split_body(body: &str) -> (&str, Vec<&str>) {
        let parts: Vec<&str> = body.split(":::").collect();
        let value = parts[0];
        let sigs = parts[1..].to_vec();
        (value, sigs)
    }

    /// Verify all signatures in a message
    fn verify_message(&self, msg: &str) -> Option<String> {
        let (body, path) = Self::parse_message(msg);
        let (value, sigs) = Self::split_body(body);
        let signers: Vec<u32> = path
            .split(':')
            .filter_map(|s| s.parse::<u32>().ok())
            .collect();

        if sigs.len() != signers.len() {
            return None;
        }

        // Verify each signature
        let body_parts: Vec<&str> = body.split(":::").collect();
        for i in 0..sigs.len() {
            let content_to_verify = body_parts[..i + 1].join(":::");

            if !self.verify_signature(signers[i], content_to_verify.as_bytes(), sigs[i]) {
                log_warn!(
                    "Node {}: signature verification failed for signer {} (path: {})",
                    self.id,
                    signers[i],
                    path
                );
                return None;
            }
        }

        Some(value.to_string())
    }

    fn commander(&mut self, sim_rx: &Receiver<SimulationCommands>) {
        let node_ids: Vec<u32> = self.tx_channels.keys().cloned().collect();
        let mut sent_tampered = false;

        for &target_id in &node_ids {
            // Check for snapshot
            if let Ok(SimulationCommands::Snapshot) = sim_rx.try_recv() {
                self.write_to_file(format!("snapshot_node_{}.json", self.id));
                return;
            }

            let msg_value = if self.is_faulty && !sent_tampered {
                sent_tampered = true;
                log_warn!(
                    "Node {} (faulty commander) sending tampered message to node {}",
                    self.id,
                    target_id
                );
                "TAMPERED VALUE".to_string()
            } else {
                self.original_message.clone()
            };

            // Sign the value with commander's private key
            let sig = self.sign_data(msg_value.as_bytes());

            // PORUKA:::SINGATURE:::X@#@path1:part
            
            // Format: value:::sig@#@commander_id
            let full_message = format!("{}:::{}@#@{}", msg_value, sig, self.id);

            log_info!(
                "Commander {} sending to node {}: {}.{}.({})",
                self.id,
                target_id,
                self.id,
                target_id,
                msg_value
            );

            self.send_msg(target_id, full_message);

            std::thread::sleep(std::time::Duration::from_secs(self.delay));
        }

        log_info!("Commander {} finished sending.", self.id);

        // Signal simulation that commander is done
        if let Some(ref tx) = self.simulation_channel_tx {
            let _ = tx.send(SimulationCommands::Stop);
        }

        // Wait for snapshot or stop command
        loop {
            match sim_rx.try_recv() {
                Ok(SimulationCommands::Snapshot) => {
                    self.write_to_file(format!("snapshot_node_{}.json", self.id));
                    return;
                }
                Ok(SimulationCommands::Stop) | Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    return;
                }
                _ => {}
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    fn lieutenant(&mut self, sim_rx: &Receiver<SimulationCommands>) {
        let m = self.faulty_node_count;
        let mut received_messages: Vec<String> = vec![];
        let mut has_tampered = false;

        let timeout = std::time::Duration::from_secs(self.delay * 2 + 5);
        let mut last_received = std::time::Instant::now();

        loop {
            // Check for snapshot command
            if let Ok(SimulationCommands::Snapshot) = sim_rx.try_recv() {
                self.write_to_file(format!("snapshot_node_{}.json", self.id));
                return;
            }

            let mut received_any = false;

            let node_ids: Vec<u32> = self.rx_channels.keys().cloned().collect();
            for sender_id in &node_ids {
                let msg = match self.get_msg(*sender_id) {
                    Some(m) => m,
                    None => continue,
                };

                received_any = true;
                last_received = std::time::Instant::now();

                // TEMP: trigger snapshot on node 0 after first message
                // if self.id == 0 && received_messages.is_empty() {
                //     log_info!("Node 0 triggering snapshot for testing");
                //     self.take_snapshot();
                // }

                let (body, path) = Self::parse_message(&msg);
                let signers: Vec<&str> = path.split(':').collect();
                let path_len = signers.len();

                log_info!(
                    "Node {} received message from node {}, path: {}",
                    self.id,
                    sender_id,
                    path
                );

                // Store the raw message
                received_messages.push(msg.clone());

                // Forward if path length < m + 1
                if path_len > m {
                    continue;
                }
                // Sign the current body (value + all previous sigs)
                let new_sig = self.sign_data(body.as_bytes());
                let new_body = format!("{}:::{}", body, new_sig);
                let new_path = format!("{}:{}", path, self.id);

                let targets: Vec<u32> = node_ids
                    .iter()
                    .filter(|id| {
                        let id_str = id.to_string();
                        !signers.contains(&id_str.as_str()) && **id != self.id
                    })
                    .cloned()
                    .collect();

                for target_id in &targets {
                    if self.is_faulty {
                        let mut rng = rand::thread_rng();
                        let corrupt_this = (!has_tampered && target_id == targets.last().unwrap())
                            || rng.gen_bool(0.5);
                        if corrupt_this {
                            has_tampered = true;
                            let (_, sigs) = Self::split_body(&new_body);
                            let corrupted_body = format!("CORRUPTED:::{}", sigs.join(":::"));
                            let corrupted_msg = format!("{}@#@{}", corrupted_body, new_path);
                            log_warn!(
                                "Node {} (faulty) sending corrupted message to node {}",
                                self.id,
                                target_id
                            );
                            self.send_msg(*target_id, corrupted_msg);
                        } else {
                            let forward_msg = format!("{}@#@{}", new_body, new_path);
                            log_info!(
                                "Node {} forwarding to node {}: path {}",
                                self.id,
                                target_id,
                                new_path
                            );
                            self.send_msg(*target_id, forward_msg);
                        }
                    } else {
                        let forward_msg = format!("{}@#@{}", new_body, new_path);
                        log_info!(
                            "Node {} forwarding to node {}: path {}",
                            self.id,
                            target_id,
                            new_path
                        );
                        self.send_msg(*target_id, forward_msg);
                    }

                    std::thread::sleep(std::time::Duration::from_secs(self.delay));
                }
            }

            if !received_any && last_received.elapsed() > timeout {
                break;
            }

            if !received_any {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }

        // Decision phase acquire lock so only one node decides at a time
        let _lock = self.decision_lock.as_ref().map(|l| l.lock().unwrap());
        log_info!("\nNode {} decision phase", self.id);
        log_info!(
            "Node {} collected {} messages",
            self.id,
            received_messages.len()
        );

        let mut decrypted_values: Vec<String> = vec![];

        for msg in &received_messages {
            let (_, path) = Self::parse_message(msg);
            match self.verify_message(msg) {
                Some(value) => {
                    log_info!(
                        "Node {} verified value: {} (path: {})",
                        self.id,
                        value,
                        path
                    );
                    decrypted_values.push(value);
                }
                None => {
                    log_warn!(
                        "Node {}: verification failed, discarding message (path: {})",
                        self.id,
                        path
                    );
                }
            }
        }

        // Remove duplicates and decide
        decrypted_values.sort();
        decrypted_values.dedup();

        let decision = if decrypted_values.len() == 1 {
            decrypted_values[0].clone()
        } else {
            DEFAULT_MESSAGE.to_string()
        };

        log_info!("Node {} decided on value: {}", self.id, decision);

        // Signal simulation that this node is done
        if let Some(ref tx) = self.simulation_channel_tx {
            let _ = tx.send(SimulationCommands::Stop);
        }
    }

    pub fn run(&mut self) {
        // Wait for simulation to give go signal
        let sim_rx = self
            .simulation_channel_rx
            .take()
            .expect("No simulation channel!");
        match sim_rx.recv() {
            Ok(SimulationCommands::Start) => {
                if self.is_faulty {
                    log_warn!("Node {} started (faulty).", self.id);
                } else {
                    log_info!("Node {} started.", self.id);
                }
            }
            _ => panic!("Node {}: unexpected signal from simulation!", self.id),
        }

        // If keys already set (rehydration), skip key exchange
        if self.private_key.is_none() {
            // Request private key from auth service
            let auth_tx = self.auth_channel_tx.as_ref().expect("No auth tx channel!");
            auth_tx
                .send(AuthCommand::GeneratePrivateKey)
                .expect("Failed to request private key");

            // Wait to receive private key
            let auth_rx = self.auth_channel_rx.as_ref().expect("No auth rx channel!");
            match auth_rx.recv().expect("Failed to receive from auth service") {
                AuthResponse::PrivateKey(key) => {
                    self.private_key = Some(key);
                    log_info!("Node {} received private key.", self.id);
                }
                _ => panic!("Node {}: expected private key from auth service!", self.id),
            }

            // Request public keys of all other nodes (retry if not yet available)
            for &other_id in self.tx_channels.keys().collect::<Vec<_>>().iter() {
                loop {
                    auth_tx
                        .send(AuthCommand::GetPublicKey(*other_id))
                        .expect("Failed to request public key");
                    match auth_rx.recv().expect("Failed to receive from auth service") {
                        AuthResponse::PublicKey(key) => {
                            self.public_keys.insert(*other_id, key);
                            log_info!(
                                "Node {} received public key for node {}.",
                                self.id,
                                other_id
                            );
                            break;
                        }
                        AuthResponse::NotFound => {
                            std::thread::sleep(std::time::Duration::from_millis(50));
                        }
                        _ => panic!("Node {}: unexpected response from auth service!", self.id),
                    }
                }
            }
        } else {
            log_info!("Node {} rehydrated with existing keys.", self.id);
        }

        if self.leader {
            self.commander(&sim_rx);
        } else {
            self.lieutenant(&sim_rx);
        }
    }
}

impl Snapshot for Node {
    fn take_snapshot(&self) {
        // Send Snapshot message to simulation
        if let Some(ref tx) = self.simulation_channel_tx {
            tx.send(SimulationCommands::Snapshot)
                .expect("Failed to send Snapshot to simulation");
        }

        // Write node state to file
        let file_path = format!("snapshot_node_{}.json", self.id);
        self.write_to_file(file_path);
    }

    fn write_to_file(&self, file_path: String) {
        // Drain in-flight messages from rx_channels
        let mut pending_msgs: HashMap<u32, Vec<String>> = HashMap::new();
        for (&sender_id, rx) in &self.rx_channels {
            let mut msgs = vec![];
            while let Ok(msg) = rx.try_recv() {
                msgs.push(msg);
            }
            if !msgs.is_empty() {
                pending_msgs.insert(sender_id, msgs);
            }
        }

        let snapshot = NodeSnapshot {
            id: self.id,
            leader: self.leader,
            is_faulty: self.is_faulty,
            delay: self.delay,
            total_nodes: self.total_nodes,
            faulty_node_count: self.faulty_node_count,
            original_message: self.original_message.clone(),
            private_key_pem: self.private_key.as_ref().map(|k| private_key_to_pem(k)),
            public_keys_pem: self
                .public_keys
                .iter()
                .map(|(id, k)| (*id, public_key_to_pem(k)))
                .collect(),
            pending_node_messages: pending_msgs,
        };

        let json = serde_json::to_string_pretty(&snapshot).expect("Failed to serialize node");
        std::fs::write(&file_path, json).expect("Failed to write node snapshot");
        log_info!("Node {} snapshot written to {}", self.id, file_path);
    }
}
