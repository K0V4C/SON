use std::{
    collections::HashMap,
    sync::mpsc::{Receiver, Sender},
};

use crate::snapshot::{AuthServiceSnapshot, Snapshot, private_key_to_pem, public_key_to_pem};
use crate::{log_info, simulation::SimulationCommands};

use rand::rngs::OsRng;
use rsa::{RsaPrivateKey, RsaPublicKey};

pub enum AuthCommand {
    GeneratePrivateKey,
    GetPublicKey(u32),
}

pub enum AuthResponse {
    PrivateKey(RsaPrivateKey),
    PublicKey(RsaPublicKey),
    NotFound,
}

#[derive(Default)]
pub struct AuthService {
    // Node id  / public key
    pub public_key_map: HashMap<u32, RsaPublicKey>,

    // Node id  / private key
    pub private_key_map: HashMap<u32, RsaPrivateKey>,

    // Channel for each node (sends AuthResponse)
    node_channels_tx: HashMap<u32, Sender<AuthResponse>>,
    // Channel for each node (receives AuthCommand)
    node_channels_rx: HashMap<u32, Receiver<AuthCommand>>,

    // Channel for communication with simulaiton
    simulation_rx: Option<Receiver<SimulationCommands>>,

    // Channel for communication with simulaiton
    simulation_tx: Option<Sender<SimulationCommands>>,
}

impl AuthService {
    fn generate_private_key(&mut self, id: u32) -> RsaPrivateKey {
        let private_key = RsaPrivateKey::new(&mut OsRng, 1024).expect("Failed to generate key");
        let public_key = RsaPublicKey::from(&private_key);

        self.public_key_map.insert(id, public_key);
        let key_clone = private_key.clone();
        self.private_key_map.insert(id, private_key);

        key_clone
    }

    fn get_public_key(&self, target_node_id: u32) -> Option<RsaPublicKey> {
        self.public_key_map.get(&target_node_id).cloned()
    }

    pub fn set_channel_tx(&mut self, tx: Sender<AuthResponse>, reciever_id: u32) {
        self.node_channels_tx.insert(reciever_id, tx);
    }

    pub fn set_channel_rx(&mut self, rx: Receiver<AuthCommand>, reciever_id: u32) {
        self.node_channels_rx.insert(reciever_id, rx);
    }

    pub fn set_sim_channel_tx(&mut self, tx: Sender<SimulationCommands>) {
        self.simulation_tx = Some(tx);
    }

    pub fn set_sim_channel_rx(&mut self, rx: Receiver<SimulationCommands>) {
        self.simulation_rx = Some(rx);
    }

    pub fn run(&mut self) {
        // Wait for start signal of simulation
        let sim_rx = self.simulation_rx.take().expect("No simulation channel!");
        match sim_rx.recv() {
            Ok(SimulationCommands::Start) => log_info!("Auth service started."),
            _ => panic!("Unexpected signal from simulation!"),
        }

        loop {
            // Collect commands first to avoid borrow conflict
            let commands: Vec<(u32, AuthCommand)> = self
                .node_channels_rx
                .iter()
                .filter_map(|(node_id, rx)| match rx.try_recv() {
                    Ok(cmd) => Some((*node_id, cmd)),
                    Err(_) => None,
                })
                .collect();

            // Process commands
            for (node_id, cmd) in commands {
                match cmd {
                    AuthCommand::GeneratePrivateKey => {
                        let private_key = self.generate_private_key(node_id);
                        if let Some(tx) = self.node_channels_tx.get(&node_id) {
                            tx.send(AuthResponse::PrivateKey(private_key))
                                .expect("Failed to send private key to node");
                        }
                    }
                    AuthCommand::GetPublicKey(target_node_id) => {
                        if let Some(tx) = self.node_channels_tx.get(&node_id) {
                            match self.get_public_key(target_node_id) {
                                Some(public_key) => {
                                    tx.send(AuthResponse::PublicKey(public_key))
                                        .expect("Failed to send public key to node");
                                }
                                None => {
                                    tx.send(AuthResponse::NotFound)
                                        .expect("Failed to send NotFound to node");
                                }
                            }
                        }
                    }
                }
            }

            // Check for commands from simulation
            match sim_rx.try_recv() {
                Ok(SimulationCommands::Stop) => {
                    log_info!("Auth service stopping.");
                    break;
                }
                Ok(SimulationCommands::Snapshot) => {
                    log_info!("Auth service: snapshot requested.");
                    self.take_snapshot();
                    break;
                }
                _ => {}
            }

            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

impl Snapshot for AuthService {
    fn take_snapshot(&self) {
        self.write_to_file("snapshot_auth_service.json".to_string());
        if let Some(ref tx) = self.simulation_tx {
            let _ = tx.send(SimulationCommands::Snapshot);
        }
    }

    fn write_to_file(&self, file_path: String) {
        let snapshot = AuthServiceSnapshot {
            public_key_map_pem: self.public_key_map.iter()
                .map(|(id, k)| (*id, public_key_to_pem(k)))
                .collect(),
            private_key_map_pem: self.private_key_map.iter()
                .map(|(id, k)| (*id, private_key_to_pem(k)))
                .collect(),
        };

        let json = serde_json::to_string_pretty(&snapshot).expect("Failed to serialize auth service");
        std::fs::write(&file_path, json).expect("Failed to write auth snapshot");
        log_info!("Auth service snapshot written to {}", file_path);
    }
}
