// Cyber Sentinel Tactical IDS Frontend controller
// Author: Antigravity

// Global App State
const appState = {
    // Mode
    offlineMode: false,
    
    // Stats & Metrics
    total_packets: 0,
    tcp: 0,
    udp: 0,
    icmp: 0,
    other: 0,
    alerts: 0,
    port_scans: 0,
    syn_floods: 0,
    icmp_floods: 0,
    brute_forces: 0,
    active_attack: 'none',
    threat_level: 'normal',
    pps: 0,
    node_health: {
        router: 100,
        firewall: 100,
        web_server: 100,
        db_server: 100
    },

    // UI Configuration
    soundEnabled: false,
    logPaused: false,
    uptimeStart: Date.now() - (3600 * 2 + 1200) * 1000, // Starts at ~2h 20m ago
    lastLogTimestamp: '',
    
    // Local Simulation state (used if backend is offline)
    simTimer: null
};

// ----------------------------------------------------
// SOUND MANAGER (Web Audio API)
// ----------------------------------------------------
let audioCtx = null;
let sirenInterval = null;

function initAudio() {
    if (!audioCtx) {
        audioCtx = new (window.AudioContext || window.webkitAudioContext)();
    }
}

function playBeep(freq, duration, type = 'sine', vol = 0.1) {
    if (!appState.soundEnabled) return;
    try {
        initAudio();
        if (audioCtx.state === 'suspended') {
            audioCtx.resume();
        }
        const osc = audioCtx.createOscillator();
        const gain = audioCtx.createGain();
        
        osc.type = type;
        osc.frequency.setValueAtTime(freq, audioCtx.currentTime);
        
        gain.gain.setValueAtTime(vol, audioCtx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.00001, audioCtx.currentTime + duration);
        
        osc.connect(gain);
        gain.connect(audioCtx.destination);
        
        osc.start();
        osc.stop(audioCtx.currentTime + duration);
    } catch (e) {
        console.error('Audio beep failed:', e);
    }
}

function playClickSound() {
    playBeep(1200, 0.05, 'triangle', 0.08);
}

function playWarningBeep() {
    playBeep(880, 0.15, 'sawtooth', 0.1);
}

function startSiren() {
    if (!appState.soundEnabled || sirenInterval) return;
    try {
        initAudio();
        sirenInterval = setInterval(() => {
            if (appState.threat_level === 'critical' && appState.soundEnabled) {
                // Alternating high-low tones
                const now = audioCtx.currentTime;
                playBeep(987.77, 0.25, 'sawtooth', 0.08); // B5 note
                setTimeout(() => {
                    if (appState.threat_level === 'critical' && appState.soundEnabled) {
                        playBeep(830.61, 0.25, 'sawtooth', 0.08); // G#5 note
                    }
                }, 300);
            } else {
                stopSiren();
            }
        }, 600);
    } catch (e) {
        console.error('Siren failed to start:', e);
    }
}

function stopSiren() {
    if (sirenInterval) {
        clearInterval(sirenInterval);
        sirenInterval = null;
    }
}

// ----------------------------------------------------
// CHART MANAGER (Chart.js Configuration)
// ----------------------------------------------------
let ppsChart = null;
const maxChartDataPoints = 20;
const chartLabels = Array(maxChartDataPoints).fill('');
const chartTrafficData = Array(maxChartDataPoints).fill(0);
const chartAlertData = Array(maxChartDataPoints).fill(0);

function initChart() {
    const ctx = document.getElementById('pps-chart').getContext('2d');
    
    // Create gradient fills
    const trafficGrad = ctx.createLinearGradient(0, 0, 0, 180);
    trafficGrad.addColorStop(0, 'rgba(0, 243, 255, 0.25)');
    trafficGrad.addColorStop(1, 'rgba(0, 243, 255, 0.00)');

    const alertGrad = ctx.createLinearGradient(0, 0, 0, 180);
    alertGrad.addColorStop(0, 'rgba(255, 0, 85, 0.25)');
    alertGrad.addColorStop(1, 'rgba(255, 0, 85, 0.00)');

    ppsChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: chartLabels,
            datasets: [
                {
                    label: 'Packets/Sec',
                    data: chartTrafficData,
                    borderColor: '#00f3ff',
                    borderWidth: 2,
                    backgroundColor: trafficGrad,
                    fill: true,
                    tension: 0.4,
                    pointRadius: 0,
                    pointHoverRadius: 4
                },
                {
                    label: 'Alert Events',
                    data: chartAlertData,
                    borderColor: '#ff0055',
                    borderWidth: 2,
                    backgroundColor: alertGrad,
                    fill: true,
                    tension: 0.4,
                    pointRadius: 0,
                    pointHoverRadius: 4
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: false // We don't need a legend, HUD titles cover it
                }
            },
            scales: {
                x: {
                    grid: {
                        color: 'rgba(255, 255, 255, 0.02)',
                        borderColor: 'transparent'
                    },
                    ticks: { display: false }
                },
                y: {
                    grid: {
                        color: 'rgba(0, 243, 255, 0.04)',
                        borderColor: 'rgba(0, 243, 255, 0.1)'
                    },
                    ticks: {
                        color: '#64748b',
                        font: { family: 'Share Tech Mono', size: 10 },
                        stepSize: 100
                    },
                    min: 0
                }
            }
        }
    });
}

function updateChartData(newPPS, newAlertsCount) {
    if (!ppsChart) return;
    
    chartTrafficData.push(newPPS);
    chartTrafficData.shift();

    chartAlertData.push(newAlertsCount * 10); // Scale alerts to be visible on chart
    chartAlertData.shift();

    ppsChart.update('none'); // Update without full animation for performance
}

// ----------------------------------------------------
// INTERACTIVE CANVAS NETWORK MAP
// ----------------------------------------------------
const canvas = document.getElementById('network-canvas');
const ctx = canvas.getContext('2d');
const particles = [];
const nodes = [];
let hoveredNode = null;

const NODE_DEFAULTS = [
    { id: 'router', label: 'CORE_ROUTER', role: 'Gateway Router', ip: '192.168.1.1', xPct: 50, yPct: 15, health: 100 },
    { id: 'firewall', label: 'SPI_FIREWALL', role: 'Network Firewall', ip: '10.0.0.1', xPct: 50, yPct: 48, health: 100 },
    { id: 'web_server', label: 'WEB_SERVER', role: 'Nginx Hosting Cluster', ip: '10.0.0.10', xPct: 25, yPct: 80, health: 100 },
    { id: 'db_server', label: 'DB_CLUSTER', role: 'PostgreSQL Database', ip: '10.0.0.20', xPct: 75, yPct: 80, health: 100 }
];

function initNetworkMap() {
    resizeCanvas();
    window.addEventListener('resize', resizeCanvas);
    
    // Setup mouse listener for interaction
    canvas.addEventListener('mousemove', handleCanvasMouseMove);
    
    // Build permanent nodes
    NODE_DEFAULTS.forEach(n => {
        nodes.push({ ...n });
    });
}

function resizeCanvas() {
    const rect = canvas.parentElement.getBoundingClientRect();
    canvas.width = rect.width;
    canvas.height = rect.height;
}

function handleCanvasMouseMove(e) {
    const rect = canvas.getBoundingClientRect();
    const mX = e.clientX - rect.left;
    const mY = e.clientY - rect.top;
    
    hoveredNode = null;
    
    // Check if mouse is over any node
    for (let node of nodes) {
        const x = (node.xPct / 100) * canvas.width;
        const y = (node.yPct / 100) * canvas.height;
        const dist = Math.hypot(mX - x, mY - y);
        if (dist < 22) {
            hoveredNode = node;
            break;
        }
    }
    
    const overlay = document.getElementById('node-details');
    if (hoveredNode) {
        document.getElementById('node-details-title').innerText = hoveredNode.label;
        document.getElementById('node-details-ip').innerText = hoveredNode.ip;
        document.getElementById('node-details-role').innerText = hoveredNode.role;
        
        let nodeHealth = appState.node_health[hoveredNode.id];
        document.getElementById('node-details-load').innerText = nodeHealth < 80 ? 'HIGH LOAD' : 'NOMINAL';
        document.getElementById('node-details-status').innerText = nodeHealth > 80 ? 'SECURE' : (nodeHealth > 50 ? 'UNDER_LOAD' : 'WARNING');
        overlay.style.opacity = '1';
    } else {
        overlay.style.opacity = '0';
    }
}

// Particle spawner
function spawnPacketParticle(isThreat = false, targetNodeId = null) {
    // Normal packet paths: Router -> Firewall -> Server
    // Threat packet paths: Direct attack targeting a specific node
    let targetId = targetNodeId;
    if (!targetId) {
        targetId = Math.random() < 0.6 ? 'web_server' : 'db_server';
    }

    const path = [];
    path.push(nodes.find(n => n.id === 'router'));
    path.push(nodes.find(n => n.id === 'firewall'));
    path.push(nodes.find(n => n.id === targetId));

    particles.push({
        path: path,
        stepIndex: 0,
        progress: 0,
        speed: isThreat ? 0.05 : 0.025 + Math.random() * 0.015,
        isThreat: isThreat,
        size: isThreat ? 4 + Math.random() * 2 : 2 + Math.random() * 1.5,
        pulseVal: 0
    });
}

function drawNetworkMap() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    // 1. Draw Connections (Network Links)
    ctx.lineWidth = 1.5;
    const rNode = nodes.find(n => n.id === 'router');
    const fNode = nodes.find(n => n.id === 'firewall');
    const wNode = nodes.find(n => n.id === 'web_server');
    const dNode = nodes.find(n => n.id === 'db_server');

    const rx = (rNode.xPct / 100) * canvas.width;
    const ry = (rNode.yPct / 100) * canvas.height;
    const fx = (fNode.xPct / 100) * canvas.width;
    const fy = (fNode.yPct / 100) * canvas.height;
    const wx = (wNode.xPct / 100) * canvas.width;
    const wy = (wNode.yPct / 100) * canvas.height;
    const dx = (dNode.xPct / 100) * canvas.width;
    const dy = (dNode.yPct / 100) * canvas.height;

    // Set glow effect for connections
    ctx.shadowBlur = 8;
    
    // Draw links
    ctx.strokeStyle = appState.active_attack !== 'none' ? 'rgba(255, 0, 85, 0.15)' : 'rgba(0, 102, 255, 0.2)';
    ctx.beginPath();
    ctx.moveTo(rx, ry);
    ctx.lineTo(fx, fy);
    ctx.moveTo(fx, fy);
    ctx.lineTo(wx, wy);
    ctx.moveTo(fx, fy);
    ctx.lineTo(dx, dy);
    ctx.stroke();

    // 2. Update and Draw Particles
    ctx.shadowBlur = 10;
    for (let i = particles.length - 1; i >= 0; i--) {
        const p = particles[i];
        p.progress += p.speed;
        
        if (p.progress >= 1.0) {
            p.progress = 0;
            p.stepIndex++;
        }
        
        // If particle finished its path, delete it
        if (p.stepIndex >= p.path.length - 1) {
            particles.splice(i, 1);
            continue;
        }

        const startNode = p.path[p.stepIndex];
        const endNode = p.path[p.stepIndex + 1];
        
        const sX = (startNode.xPct / 100) * canvas.width;
        const sY = (startNode.yPct / 100) * canvas.height;
        const eX = (endNode.xPct / 100) * canvas.width;
        const eY = (endNode.yPct / 100) * canvas.height;

        // Current interpolated coordinate
        const pX = sX + (eX - sX) * p.progress;
        const pY = sY + (eY - sY) * p.progress;

        // Draw particle
        ctx.fillStyle = p.isThreat ? '#ff0055' : '#00f3ff';
        ctx.shadowColor = p.isThreat ? '#ff0055' : '#00f3ff';
        
        ctx.beginPath();
        ctx.arc(pX, pY, p.size, 0, Math.PI * 2);
        ctx.fill();
    }

    // 3. Draw Nodes
    ctx.shadowBlur = 0; // Reset shadow for node structures
    nodes.forEach(node => {
        const x = (node.xPct / 100) * canvas.width;
        const y = (node.yPct / 100) * canvas.height;
        const nodeHealth = appState.node_health[node.id];
        
        let baseColor = '#0066ff';
        let glowColor = 'rgba(0, 102, 255, 0.4)';
        
        if (nodeHealth < 75) {
            baseColor = '#ff0055';
            glowColor = 'rgba(255, 0, 85, 0.5)';
        } else if (nodeHealth < 95) {
            baseColor = '#ff7700';
            glowColor = 'rgba(255, 119, 0, 0.4)';
        } else if (node.id === 'router') {
            baseColor = '#00f3ff';
            glowColor = 'rgba(0, 243, 255, 0.4)';
        }

        // Draw node pulse if under attack
        if (appState.active_attack !== 'none' && nodeHealth < 100) {
            const pulseRadius = 22 + Math.abs(Math.sin(Date.now() / 150)) * 14;
            ctx.strokeStyle = '#ff0055';
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.arc(x, y, pulseRadius, 0, Math.PI * 2);
            ctx.stroke();
        }

        // Draw outer ring
        ctx.strokeStyle = baseColor;
        ctx.lineWidth = 2;
        ctx.fillStyle = 'rgba(4, 10, 24, 0.9)';
        ctx.beginPath();
        ctx.arc(x, y, 18, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();

        // Inner glowing core
        ctx.fillStyle = baseColor;
        ctx.shadowColor = baseColor;
        ctx.shadowBlur = 8;
        ctx.beginPath();
        ctx.arc(x, y, 8, 0, Math.PI * 2);
        ctx.fill();
        ctx.shadowBlur = 0; // reset

        // Draw Node label text
        ctx.fillStyle = '#ffffff';
        ctx.font = '700 10px Orbitron';
        ctx.textAlign = 'center';
        ctx.fillText(node.label, x, y - 24);

        // Draw small health indicator badge
        ctx.font = '700 8px Share Tech Mono';
        ctx.fillStyle = baseColor;
        ctx.fillText(`${nodeHealth}%`, x, y + 27);
    });

    requestAnimationFrame(drawNetworkMap);
}

// Particle spawner interval (based on current packet rate PPS)
setInterval(() => {
    if (appState.pps === 0) return;
    
    // Adjust packet spawn rate to look good on canvas (not too crowded)
    const rateFactor = Math.min(10, Math.ceil(appState.pps / 80));
    const isThreat = appState.active_attack !== 'none';
    
    let target = null;
    if (appState.active_attack === 'syn_flood') target = 'web_server';
    if (appState.active_attack === 'brute_force') target = 'db_server';

    for (let i = 0; i < rateFactor; i++) {
        setTimeout(() => {
            spawnPacketParticle(isThreat, target);
        }, Math.random() * 1000);
    }
}, 1000);

// ----------------------------------------------------
// LOG & TERMINAL HANDLER
// ----------------------------------------------------
const terminalBody = document.getElementById('terminal-body');

function renderLogLine(log) {
    if (appState.logPaused) return;

    const line = document.createElement('div');
    line.className = 'terminal-line';
    
    const timeSpan = document.createElement('span');
    timeSpan.className = 'line-time';
    timeSpan.innerText = `[${log.timestamp.split(' ')[1] || log.timestamp}]`;
    
    const lvlSpan = document.createElement('span');
    const levelLower = log.level.toLowerCase();
    lvlSpan.className = `line-level level-${levelLower}`;
    lvlSpan.innerText = log.level;

    const catSpan = document.createElement('span');
    catSpan.className = 'line-category';
    catSpan.innerText = `[${log.category}]`;

    const msgSpan = document.createElement('span');
    msgSpan.className = 'line-message';
    msgSpan.innerText = log.message;

    line.appendChild(timeSpan);
    line.appendChild(lvlSpan);
    line.appendChild(catSpan);
    line.appendChild(msgSpan);

    terminalBody.appendChild(line);
    
    // Trigger sound alert on alerts
    if (log.level === 'CRITICAL' || log.level === 'WARNING') {
        playWarningBeep();
    }

    // Scroll to bottom
    terminalBody.scrollTop = terminalBody.scrollHeight;
}

// Interactive command CLI execution
document.getElementById('terminal-form').addEventListener('submit', function(e) {
    e.preventDefault();
    const input = document.getElementById('terminal-input');
    const cmd = input.value.trim();
    if (!cmd) return;

    // Log the typed command in terminal
    const userLine = document.createElement('div');
    userLine.className = 'terminal-line';
    userLine.innerHTML = `<span class="line-time">[${new Date().toLocaleTimeString()}]</span> <span style="color:#00ff66;font-weight:700">USER@CLI:~$</span> <span class="line-message">${cmd}</span>`;
    terminalBody.appendChild(userLine);
    terminalBody.scrollTop = terminalBody.scrollHeight;
    
    input.value = '';
    playClickSound();
    
    handleCLICommand(cmd);
});

function handleCLICommand(command) {
    const parts = command.toLowerCase().split(' ');
    const mainCmd = parts[0];

    // Helper to log system responses
    const logSystemReply = (msg, level = 'INFO') => {
        const mockLog = {
            timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
            level: level,
            category: 'SYS-SHELL',
            message: msg
        };
        renderLogLine(mockLog);
    };

    switch (mainCmd) {
        case '/help':
            logSystemReply('Available CLI Commands:');
            logSystemReply('  /scan         - Inject Port Scan attack simulation');
            logSystemReply('  /syn          - Inject SYN Flood attack simulation');
            logSystemReply('  /icmp         - Inject ICMP Flood attack simulation');
            logSystemReply('  /brute        - Inject database Brute Force credentials attack');
            logSystemReply('  /reset        - Reset system dashboard metrics, logs, and defense');
            logSystemReply('  /mute         - Toggle sound alert alarms');
            logSystemReply('  /status       - Display detailed Node Alpha subsystem status');
            logSystemReply('  /clear        - Clear console screen buffer');
            break;
            
        case '/clear':
            terminalBody.innerHTML = '';
            logSystemReply('Terminal console buffer cleared.');
            break;

        case '/mute':
            toggleAudio();
            logSystemReply(`Audio alert system toggled to: ${appState.soundEnabled ? 'ENABLED' : 'DISABLED'}`);
            break;

        case '/status':
            logSystemReply('--- NODE_ALPHA SUBSYSTEM REPORT ---');
            logSystemReply(`Threat Level: ${appState.threat_level.toUpperCase()} // Active Attack: ${appState.active_attack.toUpperCase()}`);
            logSystemReply(`Total packets processed: ${appState.total_packets.toLocaleString()} // Current PPS: ${appState.pps}`);
            logSystemReply(`Protocol distribution: TCP: ${appState.tcp} | UDP: ${appState.udp} | ICMP: ${appState.icmp}`);
            logSystemReply(`Health metrics: ROUTER: ${appState.node_health.router}% | FW: ${appState.node_health.firewall}% | WEB: ${appState.node_health.web_server}% | DB: ${appState.node_health.db_server}%`);
            logSystemReply('Status Nominal.');
            break;

        case '/scan':
            triggerAttackAPI('port_scan');
            break;
            
        case '/syn':
            triggerAttackAPI('syn_flood');
            break;

        case '/icmp':
            triggerAttackAPI('icmp_flood');
            break;

        case '/brute':
            triggerAttackAPI('brute_force');
            break;

        case '/reset':
            resetSystemAPI();
            break;

        default:
            logSystemReply(`Command not recognized: "${mainCmd}". Type /help for details.`, 'WARNING');
            break;
    }
}

// ----------------------------------------------------
// BACKEND API SYNC & LOCAL SIMULATION ENGINE
// ----------------------------------------------------
function updateUIDash() {
    // 1. Core values
    document.getElementById('total').innerText = appState.total_packets.toLocaleString();
    document.getElementById('tcp').innerText = appState.tcp.toLocaleString();
    document.getElementById('udp').innerText = appState.udp.toLocaleString();
    document.getElementById('icmp').innerText = appState.icmp.toLocaleString();
    document.getElementById('other').innerText = appState.other.toLocaleString();
    
    document.getElementById('alerts').innerText = appState.alerts.toLocaleString();
    document.getElementById('port_scans').innerText = appState.port_scans.toLocaleString();
    document.getElementById('syn_floods').innerText = appState.syn_floods.toLocaleString();
    document.getElementById('icmp_floods').innerText = appState.icmp_floods.toLocaleString();
    document.getElementById('brute_forces').innerText = appState.brute_forces.toLocaleString();

    document.getElementById('pps-val').innerText = appState.pps.toLocaleString();
    
    // Bandwidth calculation (estimate: packets * 1.2Kb avg / 125000 to convert to Mbps)
    const bandwidth = (appState.pps * 1200 * 8) / 1000000;
    document.getElementById('bandwidth-val').innerText = `${bandwidth.toFixed(2)} Mbps`;

    // 2. Protocols progress bars
    const computeBarWidth = (val) => appState.total_packets > 0 ? `${(val / appState.total_packets) * 100}%` : '0%';
    document.getElementById('bar-tcp').style.width = computeBarWidth(appState.tcp);
    document.getElementById('bar-udp').style.width = computeBarWidth(appState.udp);
    document.getElementById('bar-icmp').style.width = computeBarWidth(appState.icmp);
    document.getElementById('bar-other').style.width = computeBarWidth(appState.other);

    // 3. Node health progress bars and labels
    const updateNodeHealthUI = (nodeId, valElId, barElId) => {
        const val = appState.node_health[nodeId];
        document.getElementById(valElId).innerText = `${val}%`;
        const bar = document.getElementById(barElId);
        bar.style.width = `${val}%`;
        
        // Colors
        if (val < 60) {
            bar.style.background = '#ff0055';
            bar.style.boxShadow = '0 0 8px #ff0055';
            document.getElementById(valElId).style.color = '#ff0055';
        } else if (val < 85) {
            bar.style.background = '#ff7700';
            bar.style.boxShadow = '0 0 8px #ff7700';
            document.getElementById(valElId).style.color = '#ff7700';
        } else {
            bar.style.background = '#00ff66';
            bar.style.boxShadow = '0 0 8px #00ff66';
            document.getElementById(valElId).style.color = '#00ff66';
        }
    };
    updateNodeHealthUI('router', 'router-health-val', 'health-fill-router');
    updateNodeHealthUI('firewall', 'firewall-health-val', 'health-fill-firewall');
    updateNodeHealthUI('web_server', 'web-health-val', 'health-fill-web_server');
    updateNodeHealthUI('db_server', 'db-health-val', 'health-fill-db_server');

    // 4. Threat Level (DEFCON display)
    const defconLabel = document.getElementById('threat-level-val');
    const alertCard = document.getElementById('alert-card');
    const screenGlitch = document.getElementById('glitch-screen');
    const statusContainer = document.getElementById('connection-status');
    const statusLabel = document.getElementById('status-label');
    
    // Reset meter segments
    for (let i = 1; i <= 4; i++) {
        const seg = document.getElementById(`seg-${i}`);
        seg.className = 'threat-meter-segment';
        seg.style.background = '';
        seg.style.color = '';
    }

    if (appState.threat_level === 'critical') {
        defconLabel.innerText = 'CRITICAL ALERT (DEFCON 1)';
        defconLabel.className = 'status-red warning-blink';
        alertCard.classList.add('active-alarm');
        screenGlitch.classList.add('active');
        statusContainer.classList.add('critical-state');
        statusLabel.innerText = 'ATTACK IN PROGRESS';
        
        // Light up all segments red
        for (let i = 1; i <= 4; i++) {
            const seg = document.getElementById(`seg-${i}`);
            seg.classList.add('active');
            seg.style.background = '#ff0055';
            seg.style.color = '#ff0055';
        }
        
        startSiren();
    } else if (appState.threat_level === 'elevated') {
        defconLabel.innerText = 'ELEVATED ALERT (DEFCON 3)';
        defconLabel.className = 'status-orange';
        alertCard.classList.remove('active-alarm');
        screenGlitch.classList.remove('active');
        statusContainer.classList.remove('critical-state');
        statusLabel.innerText = 'HOSTILE ACTIVITY';
        
        // Light up segments 1-2 orange
        for (let i = 1; i <= 2; i++) {
            const seg = document.getElementById(`seg-${i}`);
            seg.classList.add('active');
            seg.style.background = '#ff7700';
            seg.style.color = '#ff7700';
        }
        stopSiren();
    } else {
        defconLabel.innerText = 'NOMINAL STATE (DEFCON 5)';
        defconLabel.className = 'status-green';
        alertCard.classList.remove('active-alarm');
        screenGlitch.classList.remove('active');
        statusContainer.classList.remove('critical-state');
        statusLabel.innerText = 'NETWORK NOMINAL';
        
        // Segment 1 green
        const seg = document.getElementById('seg-1');
        seg.classList.add('active');
        seg.style.background = '#00ff66';
        seg.style.color = '#00ff66';
        
        stopSiren();
    }

    // 5. Update clock and uptime
    updateUptime();
}

function updateUptime() {
    const clockEl = document.getElementById('clock');
    const uptimeEl = document.getElementById('uptime');
    
    // Clock in UTC format
    const d = new Date();
    clockEl.innerText = d.toUTCString().substring(17, 25) + ' UTC';

    // Uptime formatting
    const diff = Math.floor((Date.now() - appState.uptimeStart) / 1000);
    const hrs = Math.floor(diff / 3600).toString().padStart(2, '0');
    const mins = Math.floor((diff % 3600) / 60).toString().padStart(2, '0');
    const secs = (diff % 60).toString().padStart(2, '0');
    uptimeEl.innerText = `${hrs}h ${mins}m ${secs}s`;
}

// ----------------------------------------------------
// NETWORK REST ENDPOINTS FETCH & ACTIONS
// ----------------------------------------------------
function syncWithBackend() {
    // Poll /stats
    fetch(`/stats?_=${Date.now()}`)
    .then(response => {
        if (!response.ok) throw new Error('API down');
        return response.json();
    })
    .then(data => {
        appState.offlineMode = false;
        
        // Map backend state to local appState
        appState.total_packets = data.total_packets;
        appState.tcp = data.tcp;
        appState.udp = data.udp;
        appState.icmp = data.icmp;
        appState.other = data.other || 0;
        appState.alerts = data.alerts;
        appState.port_scans = data.port_scans;
        appState.syn_floods = data.syn_floods;
        appState.icmp_floods = data.icmp_floods;
        appState.brute_forces = data.brute_forces || 0;
        appState.active_attack = data.active_attack;
        appState.threat_level = data.threat_level;
        appState.pps = data.pps;
        appState.node_health = data.node_health;

        updateUIDash();
        updateChartData(appState.pps, appState.alerts);
        
        // Fetch logs
        return fetch(`/logs?count=15&_=${Date.now()}`);
    })
    .then(res => res.json())
    .then(logList => {
        // Find logs that are newer than what we rendered
        logList.forEach(log => {
            if (log.timestamp > appState.lastLogTimestamp) {
                renderLogLine(log);
                appState.lastLogTimestamp = log.timestamp;
            }
        });
    })
    .catch(err => {
        if (!appState.offlineMode) {
            console.warn("Backend API unreachable. Switching dashboard to local browser simulation mode...");
            appState.offlineMode = true;
            runLocalBrowserSimulation();
        }
    });
}

function triggerAttackAPI(attackType) {
    playClickSound();
    if (appState.offlineMode) {
        // Trigger simulation attack locally
        localSimInjectAttack(attackType);
    } else {
        // API Post
        fetch('/attack', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ type: attackType })
        })
        .then(res => res.json())
        .then(data => {
            console.log(`Attack ${attackType} injected successfully on server.`);
        })
        .catch(err => {
            console.error("Failed to trigger API attack. Forcing local inject.", err);
            localSimInjectAttack(attackType);
        });
    }
}

function resetSystemAPI() {
    playClickSound();
    if (appState.offlineMode) {
        localSimReset();
    } else {
        fetch('/reset', { method: 'POST' })
        .then(res => res.json())
        .then(data => {
            terminalBody.innerHTML = '';
            appState.lastLogTimestamp = '';
            console.log("System state reset on backend server.");
        })
        .catch(err => {
            console.error("Reset API failed. Resetting locally.", err);
            localSimReset();
        });
    }
}

// ----------------------------------------------------
// LOCAL SIMULATION FALLBACK ENGINE (Client-Only Mode)
// ----------------------------------------------------
function runLocalBrowserSimulation() {
    // Clear log and bootstrap simulation messages
    terminalBody.innerHTML = '';
    const bootstrapLogs = [
        { level: 'INFO', category: 'SYSTEM', message: 'Cyber Sentinel Dashboard started in Standalone Offline Mode.' },
        { level: 'INFO', category: 'SYSTEM', message: 'Core network interfaces simulated locally inside sandboxed browser window.' },
        { level: 'INFO', category: 'SYSTEM', message: 'Live visual updates, threat injector controls, audio feedback online.' }
    ];
    bootstrapLogs.forEach(l => {
        l.timestamp = new Date().toISOString().replace('T', ' ').substring(0, 19);
        renderLogLine(l);
    });

    appState.total_packets = 2500;
    appState.tcp = 1750;
    appState.udp = 500;
    appState.icmp = 150;
    appState.other = 100;
    appState.node_health = { router: 100, firewall: 100, web_server: 100, db_server: 100 };

    if (appState.simTimer) clearInterval(appState.simTimer);
    
    let attackCountdown = 0;

    appState.simTimer = setInterval(() => {
        let currentPPS = 0;
        
        // Handle local attack countdown timer
        if (appState.active_attack !== 'none') {
            attackCountdown--;
            if (attackCountdown <= 0) {
                const finishedAttack = appState.active_attack;
                appState.active_attack = 'none';
                appState.threat_level = 'normal';
                
                const returnLog = {
                    timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
                    level: 'INFO',
                    category: 'SYSTEM',
                    message: `Simulated attack [${finishedAttack.toUpperCase()}] ended. Returning to nominal filter status.`
                };
                renderLogLine(returnLog);
            }
        }

        // 1. Generate normal traffic metrics
        const baseTCP = Math.floor(Math.random() * 25) + 20;
        const baseUDP = Math.floor(Math.random() * 12) + 6;
        const baseICMP = Math.floor(Math.random() * 4) + 1;
        const baseOther = Math.floor(Math.random() * 3);

        appState.tcp += baseTCP;
        appState.udp += baseUDP;
        appState.icmp += baseICMP;
        appState.other += baseOther;
        currentPPS += (baseTCP + baseUDP + baseICMP + baseOther);

        // Inject random nominal traffic logs
        if (Math.random() < 0.15 && appState.active_attack === 'none') {
            const ports = [80, 443, 53, 22];
            const port = ports[Math.floor(Math.random() * ports.length)];
            const randomLog = {
                timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
                level: 'INFO',
                category: 'TRAFFIC',
                message: `Connection trace: client 192.168.1.${Math.floor(Math.random()*150)+2} connected to port ${port}`
            };
            renderLogLine(randomLog);
        }

        // Heal nodes gradually
        Object.keys(appState.node_health).forEach(node => {
            if (appState.node_health[node] < 100) {
                appState.node_health[node] = Math.min(100, appState.node_health[node] + 1);
            }
        });

        // 2. Generate attack traffic metrics
        if (appState.active_attack === 'syn_flood') {
            const floodTCP = Math.floor(Math.random() * 450) + 650;
            appState.tcp += floodTCP;
            currentPPS += floodTCP;
            appState.node_health.firewall = Math.max(45, appState.node_health.firewall - Math.floor(Math.random() * 5));
            appState.node_health.web_server = Math.max(55, appState.node_health.web_server - Math.floor(Math.random() * 3));
            
            if (Math.random() < 0.7) {
                appState.alerts++;
                appState.syn_floods++;
                const attackLog = {
                    timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
                    level: 'CRITICAL',
                    category: 'IDS-ALERT',
                    message: `IDS Signature match [0x442-SYN]: Flooding threshold breached on web_server (Port 80).`
                };
                renderLogLine(attackLog);
            }
        } 
        else if (appState.active_attack === 'port_scan') {
            const scanTCP = Math.floor(Math.random() * 90) + 120;
            appState.tcp += scanTCP;
            currentPPS += scanTCP;
            appState.node_health.router = Math.max(75, appState.node_health.router - 2);

            if (Math.random() < 0.6) {
                appState.alerts++;
                appState.port_scans++;
                const attackLog = {
                    timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
                    level: 'WARNING',
                    category: 'IDS-ALERT',
                    message: `Security scan alert: host 213.155.10.${Math.floor(Math.random()*254)} scanning ports [80, 21, 22, 23, 443].`
                };
                renderLogLine(attackLog);
            }
        }
        else if (appState.active_attack === 'icmp_flood') {
            const floodICMP = Math.floor(Math.random() * 550) + 750;
            appState.icmp += floodICMP;
            currentPPS += floodICMP;
            appState.node_health.router = Math.max(55, appState.node_health.router - Math.floor(Math.random() * 6));

            if (Math.random() < 0.75) {
                appState.alerts++;
                appState.icmp_floods++;
                const attackLog = {
                    timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
                    level: 'CRITICAL',
                    category: 'IDS-ALERT',
                    message: `ICMP Flood active: incoming echo packets exceeding rate threshold (Limit: 500/sec).`
                };
                renderLogLine(attackLog);
            }
        }
        else if (appState.active_attack === 'brute_force') {
            const bruteTCP = Math.floor(Math.random() * 15) + 20;
            appState.tcp += bruteTCP;
            currentPPS += bruteTCP;
            appState.node_health.db_server = Math.max(80, appState.node_health.db_server - 2);

            if (Math.random() < 0.5) {
                appState.alerts++;
                appState.brute_forces++;
                const attackLog = {
                    timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
                    level: 'WARNING',
                    category: 'IDS-ALERT',
                    message: `Brute Force target: SSH password attempts failed for user "admin" on database cluster.`
                };
                renderLogLine(attackLog);
            }
        }

        appState.total_packets = appState.tcp + appState.udp + appState.icmp + appState.other;
        appState.pps = currentPPS;

        // Render changes to UI
        updateUIDash();
        updateChartData(appState.pps, appState.alerts);

    }, 1000);

    // Injection helpers
    function localSimInjectAttack(type) {
        appState.active_attack = type;
        appState.threat_level = (type === 'syn_flood' || type === 'icmp_flood') ? 'critical' : 'elevated';
        attackCountdown = 18; // 18 seconds
        
        const alarmLog = {
            timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
            level: 'CRITICAL',
            category: 'INTRUSION',
            message: `LOCAL ATTACK INJECTED: Simulated attack payload [${type.toUpperCase()}] running locally.`
        };
        renderLogLine(alarmLog);
    }

    function localSimReset() {
        appState.total_packets = 0;
        appState.tcp = 0;
        appState.udp = 0;
        appState.icmp = 0;
        appState.other = 0;
        appState.alerts = 0;
        appState.port_scans = 0;
        appState.syn_floods = 0;
        appState.icmp_floods = 0;
        appState.brute_forces = 0;
        appState.active_attack = 'none';
        appState.threat_level = 'normal';
        appState.pps = 0;
        appState.node_health = { router: 100, firewall: 100, web_server: 100, db_server: 100 };
        terminalBody.innerHTML = '';
        
        const resetLog = {
            timestamp: new Date().toISOString().replace('T', ' ').substring(0, 19),
            level: 'INFO',
            category: 'SYSTEM',
            message: 'Dashboard reset completed successfully. Local environment restarted.'
        };
        renderLogLine(resetLog);
        updateUIDash();
    }
}

// ----------------------------------------------------
// UI EVENT BINDINGS
// ----------------------------------------------------
function toggleAudio() {
    appState.soundEnabled = !appState.soundEnabled;
    const btn = document.getElementById('btn-sound');
    
    if (appState.soundEnabled) {
        btn.classList.add('sound-active');
        btn.querySelector('.sound-icon').innerText = '🔊';
        btn.querySelector('.sound-text').innerText = 'AUDIO ON';
        playBeep(440, 0.15, 'sine', 0.1);
        setTimeout(() => playBeep(880, 0.15, 'sine', 0.1), 100);
    } else {
        btn.classList.remove('sound-active');
        btn.querySelector('.sound-icon').innerText = '🔈';
        btn.querySelector('.sound-text').innerText = 'AUDIO OFF';
        stopSiren();
    }
}

document.getElementById('btn-sound').addEventListener('click', toggleAudio);

document.getElementById('btn-pause-log').addEventListener('click', function() {
    appState.logPaused = !appState.logPaused;
    this.innerText = appState.logPaused ? 'RESUME' : 'PAUSE';
    this.style.background = appState.logPaused ? 'rgba(255, 119, 0, 0.1)' : 'transparent';
    this.style.borderColor = appState.logPaused ? '#ff7700' : 'rgba(0, 243, 255, 0.2)';
    this.style.color = appState.logPaused ? '#ff7700' : '#00f3ff';
    playClickSound();
});

document.getElementById('btn-clear-log').addEventListener('click', function() {
    terminalBody.innerHTML = '';
    playClickSound();
});

// Attack injection deck event listeners
document.querySelectorAll('.injector-btn').forEach(btn => {
    btn.addEventListener('click', function() {
        const attack = this.getAttribute('data-attack');
        triggerAttackAPI(attack);
    });
});

document.getElementById('btn-reset').addEventListener('click', resetSystemAPI);

// ----------------------------------------------------
// BOOTSTRAP INITIALIZATION
// ----------------------------------------------------
window.addEventListener('DOMContentLoaded', () => {
    initChart();
    initNetworkMap();
    
    // First poll immediate
    syncWithBackend();
    
    // Polling interval (1.0 second loop)
    setInterval(syncWithBackend, 1000);
    
    // Run canvas animation loop
    drawNetworkMap();
});
