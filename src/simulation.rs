use crate::auth_service::{AuthCommand, AuthResponse};
use crate::snapshot::{
    AuthServiceSnapshot, NodeSnapshot, SimulationSnapshot, Snapshot,
    private_key_from_pem, public_key_from_pem,
};
use crate::{auth_service::AuthService, log_info, log_warn, node::Node};
use rand::Rng;
use std::collections::HashMap;
use std::sync::mpsc;
use std::sync::mpsc::{Receiver, Sender};
use std::thread;

pub enum SimulationCommands {
    Start,
    Snapshot,
    Stop,
}

pub struct Simulation {
    auth_service: AuthService,

    total_nodes: usize,
    faulty_node_count: usize,
    leader_id: usize,
    faulty_source: bool,
    original_message: String,

    nodes: Vec<Node>,

    // Channels for comunication with AuthService
    auth_channel_tx: Option<Sender<SimulationCommands>>,
    auth_channel_rx: Option<Receiver<SimulationCommands>>,

    // Channels for communication with Nodes
    nodes_channels_tx: HashMap<u32, Sender<SimulationCommands>>,
    nodes_channels_rx: HashMap<u32, Receiver<SimulationCommands>>,

}

type ChannelMatrixString = Vec<Vec<Option<(Sender<String>, Receiver<String>)>>>;
type ChannelMatrixAuthResponse = Vec<Vec<Option<(Sender<AuthResponse>, Receiver<AuthResponse>)>>>;
type ChannelMatrixAuthCommand = Vec<Vec<Option<(Sender<AuthCommand>, Receiver<AuthCommand>)>>>;
type ChannelMatrixSimulationCommands =
    Vec<Vec<Option<(Sender<SimulationCommands>, Receiver<SimulationCommands>)>>>;

impl Simulation {
    pub fn new() -> Self {
        Simulation {
            auth_service: AuthService::default(),
            total_nodes: 0,
            faulty_node_count: 0,
            leader_id: 0,
            faulty_source: false,
            original_message: String::new(),
            nodes: vec![],
            auth_channel_tx: None,
            auth_channel_rx: None,
            nodes_channels_tx: HashMap::new(),
            nodes_channels_rx: HashMap::new(),
        }
    }

    pub fn rehydrate(&mut self, rehydration_file: String) {
        // Read master manifest
        let master_json = std::fs::read_to_string(&rehydration_file)
            .expect("Failed to read rehydration file");
        let master: SimulationSnapshot = serde_json::from_str(&master_json)
            .expect("Failed to parse simulation snapshot");

        // Read auth service snapshot
        let auth_json = std::fs::read_to_string(&master.auth_service_file)
            .expect("Failed to read auth snapshot");
        let auth_snap: AuthServiceSnapshot = serde_json::from_str(&auth_json)
            .expect("Failed to parse auth snapshot");

        // Read node snapshots
        let node_snaps: Vec<NodeSnapshot> = master.node_files.iter()
            .map(|f| {
                let json = std::fs::read_to_string(f).expect("Failed to read node snapshot");
                serde_json::from_str(&json).expect("Failed to parse node snapshot")
            })
            .collect();

        // Setup channels and fresh nodes using saved params
        self.setup(
            master.total_nodes,
            master.faulty_node_count,
            master.faulty_source,
            master.original_message,
        );

        // Populate auth service with saved keys
        for (id, pem) in &auth_snap.public_key_map_pem {
            self.auth_service.public_key_map.insert(*id, public_key_from_pem(pem));
        }
        for (id, pem) in &auth_snap.private_key_map_pem {
            self.auth_service.private_key_map.insert(*id, private_key_from_pem(pem));
        }

        // Populate nodes with saved state
        for (i, snap) in node_snaps.iter().enumerate() {
            let node = &mut self.nodes[i];
            node.leader = snap.leader;
            node.is_faulty = snap.is_faulty;
            node.delay = snap.delay;
            node.original_message = snap.original_message.clone();

            if let Some(ref pem) = snap.private_key_pem {
                node.set_private_key(private_key_from_pem(pem));
            }
            for (id, pem) in &snap.public_keys_pem {
                node.set_public_key(*id, public_key_from_pem(pem));
            }

            // Store pending messages for channel pre-fill
            for (sender_id, msgs) in &snap.pending_node_messages {
                for msg in msgs {
                    node.fill_the_node_channels.insert(*sender_id, msg.clone());
                }
            }
        }
    }

    pub fn setup(&mut self, m: usize, n: usize, faulty_source: bool, original_message: String) {
        self.total_nodes = m;
        self.faulty_node_count = n;

        // Pick a random leader (commander)
        let mut rng = rand::thread_rng();
        let leader_id = if faulty_source {
            // Pick from faulty nodes (last n nodes)
            rng.gen_range((m - n)..m)
        } else {
            // Pick from correct nodes (first m-n nodes)
            rng.gen_range(0..(m - n))
        };
        self.leader_id = leader_id;
        self.faulty_source = faulty_source;
        self.original_message = original_message.clone();
        log_info!("Leader node: {} (faulty: {})", leader_id, faulty_source);

        // Create channels

        let (
            mut node_channel_matrix,
            mut auth_service_channel_matrix,
            mut auth_service_command_matrix,
            mut from_sim_to_node,
            mut from_node_to_sim,
            mut simulation_to_auth,
            mut auth_to_simulation,
        ) = self.create_channels();

        // Create nodes
        let decision_lock = std::sync::Arc::new(std::sync::Mutex::new(()));
        let mut node_vec: Vec<Node> = vec![];
        for node_id in 0..self.total_nodes {
            let mut node = Node::new(node_id as u32);
            node.decision_lock = Some(decision_lock.clone());
            node_vec.push(node);
        }

        // Populate with node-to-node channels
        for i in 0..self.total_nodes {
            for j in (i + 1)..self.total_nodes {
                let (tx_ij, rx_ij) = node_channel_matrix[i][j]
                    .take()
                    .expect("Failed to get node channel");
                let (tx_ji, rx_ji) = node_channel_matrix[j][i]
                    .take()
                    .expect("Failed to get node channel");

                // i -> j: i sends, j receives
                node_vec[i].set_send_channel(tx_ij, j as u32);
                node_vec[j].set_rec_channel(rx_ij, i as u32);

                // j -> i: j sends, i receives
                node_vec[j].set_send_channel(tx_ji, i as u32);
                node_vec[i].set_rec_channel(rx_ji, j as u32);
            }

            // Set leader and original message
            node_vec[i].leader = i == leader_id;
            if i == leader_id {
                node_vec[i].original_message = original_message.clone();
            }

            // Set node parameters
            node_vec[i].delay = 0;
            node_vec[i].total_nodes = self.total_nodes;
            node_vec[i].faulty_node_count = self.faulty_node_count;

            // Do they lie or not
            node_vec[i].is_faulty = i >= (self.total_nodes - self.faulty_node_count);
        }

        // Setup Auth and Simulation communicaiton with the nodes
        for node_id in 0..self.total_nodes {
            //
            // Setup Auth communication with nodes
            //

            let (tx, rx) = auth_service_channel_matrix[node_id][0]
                .take()
                .expect("Failed to get channel for auth service communication");
            // Channels for recieven keys from Auth Service
            node_vec[node_id].set_auth_channel_rx(rx);
            self.auth_service.set_channel_tx(tx, node_id as u32);

            let (tx, rx) = auth_service_command_matrix[node_id][0]
                .take()
                .expect("Failed to get channel for auth service communication");
            // Channels for sending request to auth service
            node_vec[node_id].set_auth_channel_tx(tx);
            self.auth_service.set_channel_rx(rx, node_id as u32);

            //
            // Setup Simulaiton communication with Nodes
            //

            let (tx, rx) = from_sim_to_node[node_id][0]
                .take()
                .expect("Failed to get channel for auth service communication");
            self.nodes_channels_tx.insert(node_id as u32, tx);
            node_vec[node_id].set_sim_channel_rx(rx);

            let (tx, rx) = from_node_to_sim[node_id][0]
                .take()
                .expect("Failed to get channel for auth service communication");
            self.nodes_channels_rx.insert(node_id as u32, rx);
            node_vec[node_id].set_sim_channel_tx(tx);
        }

        // Setup Simulation -> Auth communication
        let (tx, rx) = simulation_to_auth[0][0]
            .take()
            .expect("Failed to get channel for auth service communication");
        self.auth_channel_tx = Some(tx);
        self.auth_service.set_sim_channel_rx(rx);

        // Setup Auth -> Simulation communication
        let (tx, rx) = auth_to_simulation[0][0]
            .take()
            .expect("Failed to get channel for auth service communication");
        self.auth_channel_rx = Some(rx);
        self.auth_service.set_sim_channel_tx(tx);

        self.nodes = node_vec;
    }

    fn create_channels(
        &self,
    ) -> (
        ChannelMatrixString,
        ChannelMatrixAuthResponse,
        ChannelMatrixAuthCommand,
        ChannelMatrixSimulationCommands,
        ChannelMatrixSimulationCommands,
        ChannelMatrixSimulationCommands,
        ChannelMatrixSimulationCommands,
    ) {
        //
        // Node to Node Communication
        //

        let node_channel_matrix: Vec<Vec<Option<(Sender<String>, Receiver<String>)>>> = (0..self
            .total_nodes)
            .map(|_| {
                (0..self.total_nodes)
                    .map(|_| Some(mpsc::channel()))
                    .collect()
            })
            .collect();

        //
        // Auth to nodes communication
        //

        // Read from auth (auth sends AuthResponse to nodes)
        let auth_service_nodes_matrix: Vec<
            Vec<Option<(Sender<AuthResponse>, Receiver<AuthResponse>)>>,
        > = (0..self.total_nodes)
            .map(|_| (0..1).map(|_| Some(mpsc::channel())).collect())
            .collect();

        // Send request to auth
        let auth_service_nodes_matrix_command: Vec<
            Vec<Option<(Sender<AuthCommand>, Receiver<AuthCommand>)>>,
        > = (0..self.total_nodes)
            .map(|_| (0..1).map(|_| Some(mpsc::channel())).collect())
            .collect();

        //
        // Nodes with Simulation communication
        //

        // Generate a vector of channels for control with simulaiton
        let from_sim_to_node: Vec<
            Vec<Option<(Sender<SimulationCommands>, Receiver<SimulationCommands>)>>,
        > = (0..self.total_nodes)
            .map(|_| (0..1).map(|_| Some(mpsc::channel())).collect())
            .collect();

        let from_node_to_sim: Vec<
            Vec<Option<(Sender<SimulationCommands>, Receiver<SimulationCommands>)>>,
        > = (0..self.total_nodes)
            .map(|_| (0..1).map(|_| Some(mpsc::channel())).collect())
            .collect();

        //
        // Auth and Simulation communication
        //

        // Generate a vector of channels for auth service communication with simulation
        let simulation_to_auth: Vec<
            Vec<Option<(Sender<SimulationCommands>, Receiver<SimulationCommands>)>>,
        > = (0..1)
            .map(|_| (0..1).map(|_| Some(mpsc::channel())).collect())
            .collect();

        let auth_to_simulation: Vec<
            Vec<Option<(Sender<SimulationCommands>, Receiver<SimulationCommands>)>>,
        > = (0..1)
            .map(|_| (0..1).map(|_| Some(mpsc::channel())).collect())
            .collect();

        return (
            node_channel_matrix,
            auth_service_nodes_matrix,
            auth_service_nodes_matrix_command,
            from_sim_to_node,
            from_node_to_sim,
            simulation_to_auth,
            auth_to_simulation,
        );
    }

    pub fn run(&mut self) {
        // Pre fill channels with rehydrated messages
        // Collect fill data first to avoid borrow issues
        let fill_data: Vec<(u32, HashMap<u32, String>)> = self.nodes.iter()
            .map(|n| (n.get_id(), n.fill_the_node_channels.clone()))
            .collect();
        for (receiver_id, pending) in &fill_data {
            for (sender_id, msg) in pending {
                // Use the sender node's tx_channel to inject the message
                let sender_node = &self.nodes[*sender_id as usize];
                if let Some(tx) = sender_node.get_tx_channel(receiver_id) {
                    tx.send(msg.clone()).expect("Failed to pre-fill channel");
                }
            }
        }

        // Spin up auth Service
        let mut auth_service = std::mem::take(&mut self.auth_service);
        let auth_handle = thread::spawn(move || {
            auth_service.run();
        });

        // Spin up all the nodes
        let mut node_handles = vec![];
        let nodes = std::mem::take(&mut self.nodes);
        for mut node in nodes.into_iter() {
            let handle = thread::spawn(move || {
                node.run();
            });
            node_handles.push(handle);
        }

        // Send message to all StartSimulation
        for i in 0..self.total_nodes {
            self.nodes_channels_tx
                .get(&(i as u32))
                .expect("Failed to send message to the node!")
                .send(SimulationCommands::Start)
                .expect("Unable to send message to the node to start");
        }

        self.auth_channel_tx
            .as_ref()
            .expect("Failed to send message to the Auth Service!")
            .send(SimulationCommands::Start)
            .expect("Unable to send the message to auth service to start");

        let timeout = std::time::Instant::now();
        let timeout_duration = std::time::Duration::from_secs(5 * 60);
        let mut finished_nodes = 0;

        'main: loop {
            // Check timeout
            if timeout.elapsed() >= timeout_duration {
                log_warn!("Timeout reached! Sending Stop to all nodes.");
                for i in 0..self.total_nodes {
                    let _ = self
                        .nodes_channels_tx
                        .get(&(i as u32))
                        .expect("Failed to get node channel")
                        .send(SimulationCommands::Stop);
                }
                let _ = self
                    .auth_channel_tx
                    .as_ref()
                    .expect("Failed to get auth channel")
                    .send(SimulationCommands::Stop);
                break;
            }

            // Check if nodes have finished
            for i in 0..self.total_nodes {
                if let Some(rx) = self.nodes_channels_rx.get(&(i as u32)) {
                    match rx.try_recv() {
                        Ok(SimulationCommands::Stop) => finished_nodes += 1,
                        Ok(SimulationCommands::Snapshot) => {
                            log_info!("Snapshot requested by node {}", i);
                            self.take_snapshot();
                            break 'main;
                        }
                        _ => {}
                    }
                }
            }

            // Check if auth service requested snapshot
            if let Some(ref rx) = self.auth_channel_rx {
                match rx.try_recv() {
                    Ok(SimulationCommands::Snapshot) => {
                        log_info!("Snapshot requested by auth service");
                        self.take_snapshot();
                        break;
                    }
                    _ => {}
                }
            }

            // All nodes finished
            if finished_nodes >= self.total_nodes {
                log_info!("All nodes finished.");
                // Tell all nodes and auth service to stop
                for i in 0..self.total_nodes {
                    if let Some(tx) = self.nodes_channels_tx.get(&(i as u32)) {
                        let _ = tx.send(SimulationCommands::Stop);
                    }
                }
                if let Some(ref tx) = self.auth_channel_tx {
                    let _ = tx.send(SimulationCommands::Stop);
                }
                break;
            }

            // Small sleep to avoid busy waiting
            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        // Wait for all the nodes to stop
        for handle in node_handles.into_iter() {
            let _ = handle.join();
        }

        let _ = auth_handle.join();
    }
}

impl Snapshot for Simulation {
    fn take_snapshot(&self) {
        // Send Snapshot to all nodes
        for i in 0..self.total_nodes {
            if let Some(tx) = self.nodes_channels_tx.get(&(i as u32)) {
                let _ = tx.send(SimulationCommands::Snapshot);
            }
        }

        // Send Snapshot to auth service
        if let Some(ref tx) = self.auth_channel_tx {
            let _ = tx.send(SimulationCommands::Snapshot);
        }

        // Write simulation state to file
        self.write_to_file("snapshot_simulation.json".to_string());
    }

    fn write_to_file(&self, file_path: String) {
        let node_files: Vec<String> = (0..self.total_nodes)
            .map(|i| format!("snapshot_node_{}.json", i))
            .collect();

        let snapshot = SimulationSnapshot {
            total_nodes: self.total_nodes,
            faulty_node_count: self.faulty_node_count,
            leader_id: self.leader_id as u32,
            faulty_source: self.faulty_source,
            original_message: self.original_message.clone(),
            node_files,
            auth_service_file: "snapshot_auth_service.json".to_string(),
        };

        let json = serde_json::to_string_pretty(&snapshot).expect("Failed to serialize simulation");
        std::fs::write(&file_path, json).expect("Failed to write simulation snapshot");
        log_info!("Simulation snapshot written to {}", file_path);
    }
}
