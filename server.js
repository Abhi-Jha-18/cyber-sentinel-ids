const express = require('express');
const path = require('path');
const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(__dirname));

// Application State
const state = {
    total_packets: 1000,
    tcp: 700,
    udp: 200,
    icmp: 50,
    other: 50,
    alerts: 0,
    port_scans: 0,
    syn_floods: 0,
    icmp_floods: 0,
    brute_forces: 0,
    active_attack: 'none',
    attack_timer: 0,
    threat_level: 'normal',
    pps: 0,
    node_health: {
        router: 100,
        firewall: 100,
        web_server: 100,
        db_server: 100
    }
};

// Circular log buffer
const logs = [];
const maxLogs = 100;

function addLog(level, category, message) {
    const timestamp = new Date().toISOString().replace('T', ' ').substring(0, 19);
    const logEntry = { timestamp, level, category, message };
    logs.push(logEntry);
    if (logs.length > maxLogs) {
        logs.shift();
    }
}

// Initial logs
addLog('INFO', 'SYSTEM', 'Cyber Sentinel Tactical IDS initialized.');
addLog('INFO', 'SYSTEM', 'Monitoring interface node_alpha [192.168.1.1] live.');
addLog('INFO', 'FIREWALL', 'Default security policies loaded successfully.');

// Traffic Generator Simulation Loop
setInterval(() => {
    let pps = 0;
    
    // Attack timer handling
    if (state.active_attack !== 'none') {
        state.attack_timer--;
        if (state.attack_timer <= 0) {
            addLog('INFO', 'SYSTEM', `Attack simulation [${state.active_attack.toUpperCase()}] ended. System returning to nominal state.`);
            state.active_attack = 'none';
            state.threat_level = 'normal';
        }
    }

    // Baseline Normal Traffic
    const baseTCP = Math.floor(Math.random() * 20) + 15;
    const baseUDP = Math.floor(Math.random() * 10) + 5;
    const baseICMP = Math.floor(Math.random() * 3) + 1;
    const baseOther = Math.floor(Math.random() * 3);

    state.tcp += baseTCP;
    state.udp += baseUDP;
    state.icmp += baseICMP;
    state.other += baseOther;
    pps += (baseTCP + baseUDP + baseICMP + baseOther);

    // Random noise logs
    if (Math.random() < 0.2 && state.active_attack === 'none') {
        const protocols = ['TCP', 'UDP', 'DNS', 'HTTP', 'HTTPS'];
        const proto = protocols[Math.floor(Math.random() * protocols.length)];
        const ports = [80, 443, 53, 22, 445];
        const port = ports[Math.floor(Math.random() * ports.length)];
        const src = `192.168.1.${Math.floor(Math.random() * 100) + 10}`;
        const dest = `10.0.0.${Math.floor(Math.random() * 10) + 5}`;
        addLog('INFO', 'TRAFFIC', `Permitted outbound ${proto} connection from ${src} to ${dest}:${port}`);
    }

    // Adjust Node Health toward 100% slowly if normal
    Object.keys(state.node_health).forEach(node => {
        if (state.node_health[node] < 100) {
            state.node_health[node] = Math.min(100, state.node_health[node] + 1);
        }
    });

    // Apply Attack Effects
    if (state.active_attack === 'syn_flood') {
        const floodTCP = Math.floor(Math.random() * 400) + 600; // 600-1000 pps
        state.tcp += floodTCP;
        pps += floodTCP;
        
        state.node_health.firewall = Math.max(45, state.node_health.firewall - Math.floor(Math.random() * 4));
        state.node_health.web_server = Math.max(60, state.node_health.web_server - Math.floor(Math.random() * 2));
        
        if (Math.random() < 0.7) {
            state.alerts++;
            state.syn_floods++;
            const src = `10.220.44.${Math.floor(Math.random() * 254) + 1}`;
            addLog('CRITICAL', 'IDS-ALERT', `SYN Flood detected: ${src} -> Web Server (Port 80/443). Flag: SYN, PPS: ${pps}`);
        }
    } 
    else if (state.active_attack === 'port_scan') {
        const scanTCP = Math.floor(Math.random() * 80) + 100;
        state.tcp += scanTCP;
        pps += scanTCP;
        
        state.node_health.router = Math.max(80, state.node_health.router - 1);
        
        if (Math.random() < 0.6) {
            state.alerts++;
            state.port_scans++;
            const src = `185.190.140.${Math.floor(Math.random() * 254) + 1}`;
            const targetPort = Math.floor(Math.random() * 1000) + 1;
            addLog('WARNING', 'IDS-ALERT', `Port Scan signature matched: ${src} scanning target port ${targetPort}`);
        }
    }
    else if (state.active_attack === 'icmp_flood') {
        const floodICMP = Math.floor(Math.random() * 500) + 700;
        state.icmp += floodICMP;
        pps += floodICMP;
        
        state.node_health.router = Math.max(50, state.node_health.router - Math.floor(Math.random() * 5));
        
        if (Math.random() < 0.7) {
            state.alerts++;
            state.icmp_floods++;
            const src = `99.88.77.${Math.floor(Math.random() * 254) + 1}`;
            addLog('CRITICAL', 'IDS-ALERT', `ICMP Echo Request Flood (Ping Sweep) from host ${src}. Threat level: Elevated`);
        }
    }
    else if (state.active_attack === 'brute_force') {
        const scanTCP = Math.floor(Math.random() * 10) + 15;
        state.tcp += scanTCP;
        pps += scanTCP;
        
        state.node_health.db_server = Math.max(85, state.node_health.db_server - 1);
        
        if (Math.random() < 0.5) {
            state.alerts++;
            state.brute_forces++;
            const src = `198.51.100.${Math.floor(Math.random() * 254) + 1}`;
            addLog('WARNING', 'IDS-ALERT', `SSH Login Failure: root password attempt mismatch from ${src} on database server`);
        }
    }

    state.total_packets = state.tcp + state.udp + state.icmp + state.other;
    state.pps = pps;

}, 1000);

// API Routes
app.get('/stats', (req, res) => {
    res.json(state);
});

app.get('/logs', (req, res) => {
    // Return logs. Query params can specify count or since_index
    const count = parseInt(req.query.count) || 20;
    res.json(logs.slice(-count));
});

app.post('/attack', (req, res) => {
    const { type } = req.body;
    const validAttacks = ['syn_flood', 'port_scan', 'icmp_flood', 'brute_force'];
    
    if (!type || !validAttacks.includes(type)) {
        return res.status(400).json({ error: 'Invalid attack type specified' });
    }

    state.active_attack = type;
    state.attack_timer = 20; // Lasts for 20 seconds
    state.threat_level = (type === 'syn_flood' || type === 'icmp_flood') ? 'critical' : 'elevated';
    
    addLog('CRITICAL', 'INTRUSION', `TACTICAL ALARM: Simulated [${type.toUpperCase()}] attack injected by administration console!`);
    
    res.json({ message: `Attack ${type} injected successfully`, state });
});

app.post('/reset', (req, res) => {
    state.total_packets = 1000;
    state.tcp = 700;
    state.udp = 200;
    state.icmp = 50;
    state.other = 50;
    state.alerts = 0;
    state.port_scans = 0;
    state.syn_floods = 0;
    state.icmp_floods = 0;
    state.brute_forces = 0;
    state.active_attack = 'none';
    state.attack_timer = 0;
    state.threat_level = 'normal';
    state.pps = 0;
    state.node_health = {
        router: 100,
        firewall: 100,
        web_server: 100,
        db_server: 100
    };
    logs.length = 0;
    addLog('INFO', 'SYSTEM', 'Dashboard statistics and state reset completed.');
    res.json({ message: 'System state reset successful', state });
});

// Serve frontend main page for any other route
app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => {
    console.log(`[Cyber Sentinel Server] Tactical IDS Running on http://localhost:${PORT}`);
});
