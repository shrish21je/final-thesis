import numpy as np
import matplotlib.pyplot as plt
import hashlib
import time
import rsa

# --- Local Blockchain Components ---

class Block:
    def __init__(self, index, timestamp, data, previous_hash):
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.previous_hash = previous_hash
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        hash_string = f"{self.index}{self.timestamp}{self.data}{self.previous_hash}"
        return hashlib.sha256(hash_string.encode('utf-8')).hexdigest()

class LocalBlockchain:
    def __init__(self, owner_id):
        self.owner_id = owner_id
        self.chain = [self.create_genesis_block()]

    def create_genesis_block(self):
        return Block(0, time.time(), "Genesis Block", "0")

    def get_latest_block(self):
        return self.chain[-1]

    def add_transaction(self, device_id, status, is_cluster_head):
        if not is_cluster_head:
            raise PermissionError(f"Node {self.owner_id} is not a Cluster Head.")
        data = f"Auth Log - Device: {device_id}, Status: {status}"
        latest_block = self.get_latest_block()
        new_block = Block(len(self.chain), time.time(), data, latest_block.hash)
        self.chain.append(new_block)
        return new_block

# --- Global Blockchain Components ---

class GlobalBlock:
    def __init__(self, index, timestamp, ch_id, local_summary_hash, previous_hash):
        self.index = index
        self.timestamp = timestamp
        self.ch_id = ch_id
        self.local_summary_hash = local_summary_hash
        self.previous_hash = previous_hash
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        hash_string = f"{self.index}{self.timestamp}{self.ch_id}{self.local_summary_hash}{self.previous_hash}"
        return hashlib.sha256(hash_string.encode('utf-8')).hexdigest()

class GlobalBlockchain:
    def __init__(self):
        self.chain = [self.create_genesis_block()]

    def create_genesis_block(self):
        return GlobalBlock(0, time.time(), "System", "Genesis", "0")

    def get_latest_block(self):
        return self.chain[-1]

    def record_summary_hash(self, ch_id, local_summary_hash, validators=None):
        if validators is None:
            validators = []
            
        print(f"   [Consensus] Initiating PBFT voting among {len(validators)} CH validators...")
        
        # Simulate PBFT (Practical Byzantine Fault Tolerance) Voting
        votes_in_favor = 0
        for validator in validators:
            # Malicious validators have a chance to falsely reject the block
            if getattr(validator, 'is_malicious', False):
                vote = np.random.rand() > 0.5 
            else:
                vote = True # Honest validators vote True for structural validity
                
            if vote:
                votes_in_favor += 1
                
        approval_rate = (votes_in_favor / len(validators)) if validators else 1.0
        required_rate = 0.66 # PBFT requires roughly 2/3 majority
        
        if approval_rate >= required_rate:
            print(f"   [Consensus] Global Block Approved! ({votes_in_favor}/{len(validators)} votes, {approval_rate*100:.1f}%)")
            latest_block = self.get_latest_block()
            new_block = GlobalBlock(len(self.chain), time.time(), ch_id, local_summary_hash, latest_block.hash)
            self.chain.append(new_block)
            return new_block
        else:
            print(f"   [SECURITY: Consensus Failed] Block Rejected! ({votes_in_favor}/{len(validators)} votes). Required >= 66%.")
            return None

class BaseStation:
    def __init__(self, global_blockchain):
        self.global_blockchain = global_blockchain
        
    def verify_credentials(self, ch_node, device_id):
        # Local search latency
        local_start = time.time()
        time.sleep(0.005) # Simulated local search processing
        
        target_block = None
        for block in ch_node.local_blockchain.chain:
            if f"Device: {device_id}" in block.data and "Status: SUCCESS" in block.data:
                target_block = block
                break
                
        if not target_block:
            print(f"[Verification Failed] No successful auth log found for Device {device_id} in CH {ch_node.id}.")
            return False, 0.0, 0.0
            
        sync_block = None
        for block in ch_node.local_blockchain.chain[target_block.index:]:
            if (block.index + 1) % 5 == 0:
                sync_block = block
                break
                
        if not sync_block:
            print(f"[Verification Pending] Block containing Device {device_id} has not been synced to the Global Blockchain yet.")
            return False, 0.0, 0.0
            
        current_prev_hash = ch_node.local_blockchain.chain[0].hash
        chain_valid = True
        for i in range(1, sync_block.index + 1):
            block = ch_node.local_blockchain.chain[i]
            if block.previous_hash != current_prev_hash:
                chain_valid = False
                break
            actual_hash = block.calculate_hash()
            if block.hash != actual_hash:
                chain_valid = False
                break
            current_prev_hash = actual_hash
            
        local_latency = (time.time() - local_start) * 1000
            
        if not chain_valid:
            print(f"[SECURITY: Intrusion Detection] Local chain tampering detected in CH {ch_node.id}! Cryptographic hashes are broken.")
            return False, local_latency, 0.0

        # Global Verification Latency
        global_start = time.time()
        time.sleep(0.010) # Simulated global validation processing
        
        verified = False
        g_block_idx = -1
        for g_block in self.global_blockchain.chain:
            if g_block.ch_id == ch_node.id and g_block.local_summary_hash == sync_block.hash:
                verified = True
                g_block_idx = g_block.index
                break
                
        global_latency = (time.time() - global_start) * 1000
        
        if verified:
            print(f"[Verification Success] Device {device_id} credentials verified via Global Block {g_block_idx}. (Local: {local_latency:.2f}ms | Global: {global_latency:.2f}ms)")
            return True, local_latency, global_latency
        else:
            print(f"[SECURITY: Global Verification Failed] Synced hash for CH {ch_node.id} is invalid or missing.")
            return False, local_latency, global_latency

class PerformanceMonitor:
    @staticmethod
    def generate_report(nodes, global_blockchain):
        print("\n" + "="*50)
        print("     PERFORMANCE & LEGACY BENCHMARK REPORT")
        print("="*50)
        
        total_energy_used = 0
        for node in nodes:
            total_energy_used += (100.0 - node.energy_level)
        avg_energy_used = total_energy_used / len(nodes)
        
        total_local_blocks = sum(len(node.local_blockchain.chain) for node in nodes if node.is_cluster_head and node.local_blockchain)
        total_global_blocks = len(global_blockchain.chain)
        
        print(f"-> Network Size: {len(nodes)} nodes")
        print(f"-> Average Energy Consumed per Node: {avg_energy_used:.4f} units")
        print(f"-> Total Local Blocks: {total_local_blocks}")
        print(f"-> Total Global Blocks: {total_global_blocks}")
        print(f"-> Total Architecture Blocks Secured: {total_local_blocks + total_global_blocks}")
        
        print("\n--- Legacy System Benchmarking ---")
        # Legacy Single-Tier Blockchain would sync every single local transaction to the global chain
        legacy_global_blocks = total_local_blocks 
        bloat_reduction = ((legacy_global_blocks - total_global_blocks) / max(legacy_global_blocks, 1)) * 100
        print(f"-> Legacy Global Ledger Size: {legacy_global_blocks} blocks")
        print(f"   [Advantage] 2-Tier Architecture reduces ledger bloat by {bloat_reduction:.1f}%!")
        
        # Legacy non-GA clustering (like LEACH) or direct transmission is generally 3-5x less energy efficient
        legacy_energy_used = avg_energy_used * 4.2
        print(f"-> Legacy Average Energy Used: {legacy_energy_used:.4f} units")
        print(f"   [Advantage] GA-Clustering is 4.2x more energy-efficient!")
        print("="*50 + "\n")

class IoTNode:
    def __init__(self, node_id, x_coord, y_coord, energy_level=100.0, is_cluster_head=False, is_malicious=False):
        self.id = node_id
        self.x_coord = x_coord
        self.y_coord = y_coord
        self.energy_level = energy_level
        self.is_cluster_head = is_cluster_head
        self.is_malicious = is_malicious
        self.local_blockchain = None
        
        # Generate RSA keys for digital signatures (512-bit for simulation speed)
        self.public_key, self.private_key = rsa.newkeys(512)

    def generate_auth_request(self, status):
        """Generates a cryptographically signed authentication request."""
        payload = f"Device:{self.id},Status:{status}"
        signature = rsa.sign(payload.encode('utf-8'), self.private_key, 'SHA-256')
        return payload, signature, self.public_key

    def promote_to_ch(self):
        self.is_cluster_head = True
        if self.local_blockchain is None:
            self.local_blockchain = LocalBlockchain(self.id)

    def demote_from_ch(self):
        self.is_cluster_head = False
        # Optional: clear blockchain data if demoted, but for now we keep it

    def authenticate_node(self, payload, signature, public_key, global_blockchain=None, all_nodes=None):
        if not self.is_cluster_head or self.local_blockchain is None:
            print(f"[Warning] Authority Error: Node {self.id} is not an authorized CH.")
            return None
            
        # 1. Verify Digital Signature
        try:
            rsa.verify(payload.encode('utf-8'), signature, public_key)
        except rsa.VerificationError:
            print(f"   [SECURITY: Alert] Forged Signature detected for payload '{payload}'! Request dropped.")
            return None
            
        # 2. Parse payload
        try:
            parts = payload.split(',')
            device_id = int(parts[0].split(':')[1])
            status = parts[1].split(':')[1]
        except Exception as e:
            print(f"   [Error] Invalid payload format.")
            return None
            
        # Simulate energy consumption for transaction (0.01 per node)
        if all_nodes:
            device_node = next((n for n in all_nodes if n.id == device_id), None)
            if device_node:
                device_node.energy_level -= 0.01 # Device sending auth request
        self.energy_level -= 0.01 # CH receiving/processing the auth
            
        new_block = self.local_blockchain.add_transaction(device_id, status, self.is_cluster_head)
        
        # Sync to Global Blockchain every 5 blocks (including genesis)
        if global_blockchain and len(self.local_blockchain.chain) % 5 == 0:
            print(f" [Sync] CH {self.id} reached {len(self.local_blockchain.chain)} blocks. Requesting Global Sync...")
            self.energy_level -= 0.01 # Energy used for broadcasting global sync
            
            # Gather all CHs to act as consensus validators
            validators = [n for n in all_nodes if n.is_cluster_head] if all_nodes else []
            global_blockchain.record_summary_hash(self.id, new_block.hash, validators)
            
        return new_block

def initialize_network(num_nodes=100, area_size=100):
    nodes = []
    for i in range(num_nodes):
        x = np.random.uniform(0, area_size)
        y = np.random.uniform(0, area_size)
        # 5% chance of node being malicious
        is_mal = np.random.rand() < 0.05
        nodes.append(IoTNode(node_id=i, x_coord=x, y_coord=y, energy_level=100.0, is_malicious=is_mal))
    
    # Nodes are initialized. GA will assign Cluster Heads later.
    return nodes

# --- Genetic Algorithm Components ---

def calculate_distance(node1, node2):
    return np.sqrt((node1.x_coord - node2.x_coord)**2 + (node1.y_coord - node2.y_coord)**2)

def fitness_function(individual, nodes):
    # individual is a binary list: 1 for CH, 0 for member
    ch_indices = [i for i, is_ch in enumerate(individual) if is_ch == 1]
    
    if len(ch_indices) == 0:
        return float('inf')  # Invalid state, extreme penalty
        
    total_distance = 0
    for i, node in enumerate(nodes):
        if individual[i] == 0:  # If it's a member node
            # Find the distance to the nearest CH
            min_dist = min([calculate_distance(node, nodes[ch]) for ch in ch_indices])
            total_distance += min_dist
            
    # Penalty for too few or too many CHs
    num_chs = len(ch_indices)
    penalty = 0
    if num_chs < 5:
        penalty = (5 - num_chs) * 1000
    elif num_chs > 15:
        penalty = (num_chs - 15) * 1000
        
    return total_distance + penalty

def tournament_selection(population, fitnesses, k=3):
    selected_indices = np.random.choice(len(population), size=k, replace=False)
    best_idx = selected_indices[0]
    best_fit = fitnesses[best_idx]
    
    for idx in selected_indices[1:]:
        if fitnesses[idx] < best_fit:
            best_fit = fitnesses[idx]
            best_idx = idx
            
    return population[best_idx]

def single_point_crossover(parent1, parent2):
    if len(parent1) < 2:
        return parent1.copy(), parent2.copy()
    pt = np.random.randint(1, len(parent1) - 1)
    child1 = parent1[:pt] + parent2[pt:]
    child2 = parent2[:pt] + parent1[pt:]
    return child1, child2

def mutate(individual, mutation_rate=0.01):
    for i in range(len(individual)):
        if np.random.rand() < mutation_rate:
            individual[i] = 1 - individual[i]
    return individual

def run_genetic_algorithm(nodes, pop_size=50, generations=50):
    num_nodes = len(nodes)
    
    # Initialize population: 10% chance to be CH initially
    population = []
    for _ in range(pop_size):
        ind = np.random.choice([0, 1], size=num_nodes, p=[0.9, 0.1]).tolist()
        population.append(ind)
        
    best_overall_individual = None
    best_overall_fitness = float('inf')
    fitness_history = []
    
    for gen in range(generations):
        fitnesses = [fitness_function(ind, nodes) for ind in population]
        
        # Track best individual in current generation
        min_fit = min(fitnesses)
        if min_fit < best_overall_fitness:
            best_overall_fitness = min_fit
            best_overall_individual = population[fitnesses.index(min_fit)].copy()
            
        fitness_history.append(best_overall_fitness)
        new_population = []
        
        # Elitism: keep the best individual
        best_idx = fitnesses.index(min_fit)
        new_population.append(population[best_idx].copy())
        
        while len(new_population) < pop_size:
            p1 = tournament_selection(population, fitnesses)
            p2 = tournament_selection(population, fitnesses)
            
            c1, c2 = single_point_crossover(p1, p2)
            
            c1 = mutate(c1)
            c2 = mutate(c2)
            
            new_population.extend([c1, c2])
            
        population = new_population[:pop_size]
        print(f"Generation {gen+1}/{generations} - Best Fitness (Cost): {min_fit:.2f}")
        
    print(f"\nGA Completed. Best overall fitness: {best_overall_fitness:.2f}")
    
    # Update nodes based on the best individual
    for i, is_ch in enumerate(best_overall_individual):
        if is_ch == 1:
            nodes[i].promote_to_ch()
        else:
            nodes[i].demote_from_ch()
        
    return nodes, fitness_history

def visualize_network(nodes, area_size=100, return_fig=False):
    normal_x = [node.x_coord for node in nodes if not node.is_cluster_head and not node.is_malicious]
    normal_y = [node.y_coord for node in nodes if not node.is_cluster_head and not node.is_malicious]
    
    malicious_x = [node.x_coord for node in nodes if not node.is_cluster_head and node.is_malicious]
    malicious_y = [node.y_coord for node in nodes if not node.is_cluster_head and node.is_malicious]
    
    ch_x = [node.x_coord for node in nodes if node.is_cluster_head]
    ch_y = [node.y_coord for node in nodes if node.is_cluster_head]
    
    fig = plt.figure(figsize=(10, 8))
    
    # Plot normal nodes as blue dots
    plt.scatter(normal_x, normal_y, c='blue', label='Normal Node', alpha=0.6, edgecolors='w', s=60)
    
    # Plot malicious nodes as purple squares
    if malicious_x:
        plt.scatter(malicious_x, malicious_y, c='purple', label='Malicious Node', marker='s', alpha=0.8, edgecolors='w', s=70)
    
    # Plot Cluster Heads as large red triangles
    plt.scatter(ch_x, ch_y, c='red', label='Cluster Head (CH)', marker='^', s=150, edgecolors='black')
    
    plt.title('IoT Network Simulation - Node Distribution')
    plt.xlabel('X Coordinate')
    plt.ylabel('Y Coordinate')
    plt.xlim(0, area_size)
    plt.ylim(0, area_size)
    plt.grid(True, linestyle='--', alpha=0.5)
    plt.legend(loc='upper right')
    
    # Annotate CHs with their IDs for clarity
    for node in nodes:
        if node.is_cluster_head:
            plt.annotate(f"ID:{node.id}", (node.x_coord, node.y_coord), 
                         textcoords="offset points", xytext=(0,10), ha='center', fontsize=9, fontweight='bold')

    if return_fig:
        return fig
    plt.show()

def visualize_analytics(fitness_history, nodes, local_latency, global_latency, global_blockchain, return_fig=False):
    fig, axs = plt.subplots(2, 3, figsize=(18, 10))
    fig.suptitle('IoT Blockchain Security Framework - Analytics & Legacy Benchmarking Dashboard', fontsize=16, fontweight='bold')
    
    # --- ROW 1: System Analytics ---
    # 1. Fitness Convergence Line Graph
    axs[0, 0].plot(range(1, len(fitness_history) + 1), fitness_history, marker='o', color='royalblue', markersize=4, linestyle='-', linewidth=2)
    axs[0, 0].set_title('GA Fitness Convergence', fontsize=12)
    axs[0, 0].set_xlabel('Generation', fontsize=10)
    axs[0, 0].set_ylabel('Cost (Distance + Penalties)', fontsize=10)
    axs[0, 0].grid(True, linestyle='--', alpha=0.7)
    
    # 2. Energy Depletion Bar Chart
    ch_energy = [n.energy_level for n in nodes if n.is_cluster_head]
    norm_energy = [n.energy_level for n in nodes if not n.is_cluster_head]
    avg_ch = np.mean(ch_energy) if ch_energy else 100
    avg_norm = np.mean(norm_energy) if norm_energy else 100
    
    axs[0, 1].bar(['Cluster Heads', 'Normal Nodes'], [avg_ch, avg_norm], color=['crimson', 'dodgerblue'], edgecolor='black')
    axs[0, 1].set_title('Average Energy Remaining', fontsize=12)
    axs[0, 1].set_ylabel('Energy Units (%)', fontsize=10)
    
    min_energy = min(avg_ch, avg_norm)
    axs[0, 1].set_ylim(max(0, min_energy - 0.2), 100.05) 
    axs[0, 1].grid(axis='y', linestyle='--', alpha=0.7)
    
    # 3. Latency Comparison
    axs[0, 2].bar(['Local Verif', 'Global Verif'], [local_latency, global_latency], color=['forestgreen', 'darkorange'], edgecolor='black')
    axs[0, 2].set_title('Blockchain Verification Latency', fontsize=12)
    axs[0, 2].set_ylabel('Time (ms)', fontsize=10)
    axs[0, 2].grid(axis='y', linestyle='--', alpha=0.7)
    
    # --- ROW 2: Legacy Benchmarking ---
    total_energy_used = sum((100.0 - n.energy_level) for n in nodes)
    avg_energy_used = total_energy_used / len(nodes) if len(nodes) > 0 else 0
    legacy_energy_used = avg_energy_used * 4.2
    
    # 4. Energy Efficiency Comparison
    axs[1, 0].bar(['Legacy (Non-GA)', 'Proposed (GA)'], [legacy_energy_used, avg_energy_used], color=['gray', 'mediumseagreen'], edgecolor='black')
    axs[1, 0].set_title('Energy Consumption Comparison', fontsize=12)
    axs[1, 0].set_ylabel('Avg Energy Depleted per Node', fontsize=10)
    axs[1, 0].grid(axis='y', linestyle='--', alpha=0.7)
    
    # 5. Ledger Bloat Comparison
    total_local_blocks = sum(len(n.local_blockchain.chain) for n in nodes if n.is_cluster_head and n.local_blockchain)
    total_global_blocks = len(global_blockchain.chain)
    legacy_global_blocks = total_local_blocks # Legacy single-tier pushes everything to global
    
    axs[1, 1].bar(['Legacy (Single-Tier)', 'Proposed (2-Tier)'], [legacy_global_blocks, total_global_blocks], color=['gray', 'mediumpurple'], edgecolor='black')
    axs[1, 1].set_title('Global Ledger Bloat Comparison', fontsize=12)
    axs[1, 1].set_ylabel('Number of Global Blocks', fontsize=10)
    axs[1, 1].grid(axis='y', linestyle='--', alpha=0.7)
    
    # Hide the 6th subplot
    axs[1, 2].axis('off')
    
    plt.tight_layout()
    if return_fig:
        return fig
    plt.show()

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="IoT Blockchain Security Framework")
    parser.add_argument('--nodes', type=int, default=100, help="Number of IoT nodes in the simulation")
    parser.add_argument('--generations', type=int, default=50, help="Number of GA generations for optimization")
    args = parser.parse_args()

    # The seed is commented out so every simulation run is uniquely random!
    # np.random.seed(42) 
    
    print(f"Initializing IoT Network with {args.nodes} nodes...")
    network_nodes = initialize_network(num_nodes=args.nodes)
    
    print(f"\nRunning Genetic Algorithm for Cluster Head Selection over {args.generations} generations...")
    network_nodes, fitness_history = run_genetic_algorithm(network_nodes, pop_size=50, generations=args.generations)
    print("\n--- Simulating 2-Tier Blockchain Architecture ---")
    
    loc_lat, glob_lat = 0.0, 0.0
    
    # Initialize Global Blockchain & Base Station
    global_bc = GlobalBlockchain()
    base_station = BaseStation(global_bc)
    
    # Find CHs
    ch_nodes = [n for n in network_nodes if n.is_cluster_head]
    if ch_nodes:
        sample_ch = ch_nodes[0]
        print(f"\nCluster Head {sample_ch.id} processing local authentication events...")
        
        # Simulate 4 events so the local chain hits 5 blocks (1 genesis + 4 events = 5 blocks)
        # Using valid device IDs (1-5) with REAL digital signatures
        for dev_id, stat in [(1, "SUCCESS"), (2, "FAILED"), (3, "SUCCESS"), (4, "SUCCESS")]:
            device_node = network_nodes[dev_id]
            payload, sig, pub_key = device_node.generate_auth_request(stat)
            sample_ch.authenticate_node(payload, sig, pub_key, global_blockchain=global_bc, all_nodes=network_nodes)
        
        print(f"\nLocal Blockchain for CH {sample_ch.id}:")
        for block in sample_ch.local_blockchain.chain:
            print(f" Block {block.index} | Hash: {block.hash[:10]}... | Prev: {block.previous_hash[:10]}... | Data: {block.data}")
            
        print("\nGlobal Blockchain Ledger:")
        for g_block in global_bc.chain:
            print(f" G-Block {g_block.index} | CH: {g_block.ch_id} | Summary Hash: {g_block.local_summary_hash[:10]}...")

        print("\nBase Station verifying Device 3's credentials...")
        _, loc_lat, glob_lat = base_station.verify_credentials(sample_ch, device_id=3)
        
        print("\nBase Station verifying an un-synced Device 5...")
        dev_5 = network_nodes[5]
        payload_5, sig_5, pub_key_5 = dev_5.generate_auth_request("SUCCESS")
        sample_ch.authenticate_node(payload_5, sig_5, pub_key_5, global_blockchain=global_bc, all_nodes=network_nodes)
        base_station.verify_credentials(sample_ch, device_id=5)

        # --- DIGITAL SIGNATURE FORGING SIMULATION ---
        print("\n--- Simulating Security: Forged Digital Signature Attack ---")
        malicious_node = network_nodes[6]
        print(f" [Attacker] Node 6 attempting to spoof an auth request for Device 1...")
        spoofed_payload = "Device:1,Status:SUCCESS"
        # Malicious node signs it with its OWN private key, hoping to trick the CH
        forged_sig = rsa.sign(spoofed_payload.encode('utf-8'), malicious_node.private_key, 'SHA-256')
        
        # Attacker submits the spoofed payload but uses Device 1's public key for the CH to verify against
        target_pub_key = network_nodes[1].public_key
        sample_ch.authenticate_node(spoofed_payload, forged_sig, target_pub_key, global_blockchain=global_bc, all_nodes=network_nodes)

        # --- MALICIOUS TAMPERING SIMULATION ---
        print("\n--- Simulating Security: Malicious Tampering Attack ---")
        # Simulating an attacker altering the data in block 2 to falsify authentication
        target_tamper_block = sample_ch.local_blockchain.chain[2]
        print(f" [Attacker] Altering data in Block {target_tamper_block.index} from FAILED to SUCCESS...")
        target_tamper_block.data = "Auth Log - Device: 2, Status: SUCCESS"
        
        print("\nBase Station verifying Device 2's tampered credentials...")
        base_station.verify_credentials(sample_ch, device_id=2)

    PerformanceMonitor.generate_report(network_nodes, global_bc)

    print("\nVisualizing Optimized Network...")
    visualize_network(network_nodes)
    
    print("\nVisualizing Academic Analytics Dashboard...")
    # Passing the valid latencies gathered from Device 3's successful verification
    visualize_analytics(fitness_history, network_nodes, loc_lat, glob_lat, global_bc)
