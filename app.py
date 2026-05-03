import streamlit as st
import numpy as np
import time

# Import the simulation logic
from iot_network import (
    initialize_network, run_genetic_algorithm, GlobalBlockchain, 
    BaseStation, visualize_network, visualize_analytics
)

st.set_page_config(page_title="IoT Security Simulation", layout="wide", page_icon="🛡️")

st.title("🛡️ Decentralized IoT Security Simulation")
st.markdown("### A 2-Tier Blockchain Architecture optimized with Genetic Algorithms")
st.markdown("---")

st.sidebar.header("Simulation Parameters")
num_nodes = st.sidebar.slider("Number of IoT Nodes", min_value=50, max_value=200, value=100, step=10)
generations = st.sidebar.slider("GA Generations", min_value=10, max_value=100, value=50, step=10)
malicious_attack = st.sidebar.checkbox("Simulate Malicious Attacks", value=True)

if st.sidebar.button("Run Simulation", type="primary"):
    # 1. Initialize Network
    with st.spinner("Initializing IoT Network..."):
        network_nodes = initialize_network(num_nodes=num_nodes)
        time.sleep(0.5)
        st.success(f"Successfully initialized {num_nodes} nodes (~5% Malicious)")
        
    # 2. Run GA
    with st.spinner("Optimizing Clusters via Genetic Algorithm..."):
        network_nodes, fitness_history = run_genetic_algorithm(network_nodes, pop_size=50, generations=generations)
        st.success(f"Genetic Algorithm Converged! Best Fitness: {fitness_history[-1]:.2f}")
        
    # 3. Simulate 2-Tier Blockchain
    st.markdown("---")
    st.subheader("🔗 Blockchain Security Events")
    
    loc_lat, glob_lat = 0.0, 0.0
    global_bc = GlobalBlockchain()
    base_station = BaseStation(global_bc)
    
    ch_nodes = [n for n in network_nodes if n.is_cluster_head]
    if ch_nodes:
        sample_ch = ch_nodes[0]
        st.info(f"**Cluster Head {sample_ch.id}** processing local authentication events...")
        
        # Simulate local events
        for dev_id, stat in [(1, "SUCCESS"), (2, "FAILED"), (3, "SUCCESS"), (4, "SUCCESS")]:
            device_node = network_nodes[dev_id] if dev_id < len(network_nodes) else network_nodes[0]
            payload, sig, pub_key = device_node.generate_auth_request(stat)
            sample_ch.authenticate_node(payload, sig, pub_key, global_blockchain=global_bc, all_nodes=network_nodes)
            
        st.write(f"Base Station verifying Device 3's credentials via CH {sample_ch.id}...")
        _, loc_lat, glob_lat = base_station.verify_credentials(sample_ch, device_id=3)
        
        if malicious_attack:
            st.error("🚨 ATTACK SIMULATIONS INITIATED")
            
            # Signature Forgery
            st.warning("1. Attacker attempting to forge digital signature...")
            malicious_node = network_nodes[6] if len(network_nodes) > 6 else network_nodes[0]
            spoofed_payload = "Device:1,Status:SUCCESS"
            
            import rsa
            forged_sig = rsa.sign(spoofed_payload.encode('utf-8'), malicious_node.private_key, 'SHA-256')
            target_pub_key = network_nodes[1].public_key if len(network_nodes) > 1 else network_nodes[0].public_key
            sample_ch.authenticate_node(spoofed_payload, forged_sig, target_pub_key, global_blockchain=global_bc, all_nodes=network_nodes)
            
            # Tampering
            st.warning("2. Attacker altering data in Local Blockchain...")
            if len(sample_ch.local_blockchain.chain) > 2:
                target_tamper_block = sample_ch.local_blockchain.chain[2]
                target_tamper_block.data = "Auth Log - Device: 2, Status: SUCCESS"
                base_station.verify_credentials(sample_ch, device_id=2)

    st.markdown("---")
    col1, col2 = st.columns([1, 2])
    
    with col1:
        st.subheader("📊 Optimized Network Topology")
        st.markdown("Red triangles represent Genetic Algorithm selected Cluster Heads. Purple squares represent Malicious Nodes.")
        fig_network = visualize_network(network_nodes, return_fig=True)
        st.pyplot(fig_network)
        
    with col2:
        st.subheader("📈 Performance & Legacy Benchmarking Dashboard")
        st.markdown("Visual validation of the architecture compared against simulated legacy baseline systems.")
        fig_analytics = visualize_analytics(fitness_history, network_nodes, loc_lat, glob_lat, global_bc, return_fig=True)
        st.pyplot(fig_analytics)
