import { useEffect, useState } from "react";
import { ShieldAlert, Activity, Radio, Wifi, Zap } from "lucide-react";

const BACKEND_HTTP =
  import.meta.env.VITE_API_URL ||
  (window.location.hostname.includes("github.dev")
    ? `https://${window.location.hostname.replace("-5173.", "-8000.")}`
    : "http://localhost:8000");

const BACKEND_WS = BACKEND_HTTP.replace(/^http/, "ws") + "/ws/live";

export default function App() {
  const [stats, setStats] = useState({ TCP: 0, UDP: 0, ARP: 0, OTHER: 0 });
  const [alerts, setAlerts] = useState([]);
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    fetch(`${BACKEND_HTTP}/api/stats`)
      .then((res) => res.json())
      .then((data) => {
        if (data.protocols) setStats(data.protocols);
        if (data.recent_alerts) setAlerts(data.recent_alerts);
      })
      .catch(console.error);

    const ws = new WebSocket(BACKEND_WS);
    ws.onopen = () => setConnected(true);
    ws.onclose = () => setConnected(false);
    ws.onmessage = (event) => {
      const msg = JSON.parse(event.data);
      if (msg.event === "STATS") setStats(msg.data);
      if (msg.event === "ALERT") {
        setAlerts((prev) => [msg.data, ...prev]);
      }
    };

    return () => ws.close();
  }, []);

  const triggerSimulation = async (type) => {
    await fetch(`${BACKEND_HTTP}/api/simulate/${type}`, { method: "POST" });
  };

  return (
    <div style={{ minHeight: "100vh", background: "#0f172a", color: "#f8fafc", padding: "2rem", fontFamily: "system-ui, sans-serif" }}>
      <header style={{ display: "flex", flexWrap: "wrap", gap: "1rem", justifyContent: "space-between", alignItems: "center", borderBottom: "1px solid #1e293b", paddingBottom: "1rem", marginBottom: "2rem" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
          <ShieldAlert size={32} color="#ef4444" />
          <div>
            <h1 style={{ margin: 0, fontSize: "1.5rem" }}>NetGuard IDS</h1>
            <small style={{ color: "#94a3b8" }}>Real-Time Packet Inspection & Intrusion Detection</small>
          </div>
        </div>

        <div style={{ display: "flex", gap: "0.75rem", alignItems: "center" }}>
          <button onClick={() => triggerSimulation("port-scan")} style={{ background: "#f59e0b", color: "#0f172a", border: "none", padding: "0.5rem 0.9rem", borderRadius: "6px", fontWeight: "600", cursor: "pointer", display: "flex", alignItems: "center", gap: "0.35rem" }}>
            <Zap size={15} /> Simulate Port Scan
          </button>
          <button onClick={() => triggerSimulation("arp-spoof")} style={{ background: "#ef4444", color: "#fff", border: "none", padding: "0.5rem 0.9rem", borderRadius: "6px", fontWeight: "600", cursor: "pointer", display: "flex", alignItems: "center", gap: "0.35rem" }}>
            <Zap size={15} /> Simulate ARP Spoof
          </button>
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", background: "#1e293b", padding: "0.5rem 1rem", borderRadius: "999px" }}>
            <Radio size={16} color={connected ? "#22c55e" : "#ef4444"} />
            <span style={{ fontSize: "0.875rem" }}>{connected ? "Live 24×7" : "Reconnecting..."}</span>
          </div>
        </div>
      </header>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))", gap: "1rem", marginBottom: "2rem" }}>
        {Object.entries(stats).map(([proto, count]) => (
          <div key={proto} style={{ background: "#1e293b", padding: "1.25rem", borderRadius: "0.75rem", border: "1px solid #334155" }}>
            <div style={{ display: "flex", justifyContent: "space-between", color: "#94a3b8", fontSize: "0.875rem" }}>
              <span>{proto} PACKETS</span>
              <Activity size={16} />
            </div>
            <div style={{ fontSize: "2rem", fontWeight: "bold", marginTop: "0.5rem", color: "#38bdf8" }}>{count}</div>
          </div>
        ))}
      </div>

      <h2 style={{ display: "flex", alignItems: "center", gap: "0.5rem", fontSize: "1.25rem" }}>
        <Wifi size={20} color="#f59e0b" /> Threat Alert Feed ({alerts.length})
      </h2>

      {alerts.length === 0 ? (
        <div style={{ background: "#1e293b", padding: "2rem", borderRadius: "0.75rem", textAlign: "center", color: "#94a3b8" }}>
          Monitoring network traffic. Click a simulation button above to test real-time detection.
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem" }}>
          {alerts.map((alert, idx) => (
            <div
              key={idx}
              style={{
                background: "#1e293b",
                borderLeft: `4px solid ${alert.severity === "CRITICAL" ? "#ef4444" : "#f59e0b"}`,
                padding: "1rem 1.25rem",
                borderRadius: "0.5rem",
              }}
            >
              <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "0.25rem" }}>
                <strong style={{ color: alert.severity === "CRITICAL" ? "#fca5a5" : "#fcd34d" }}>
                  [{alert.severity}] {alert.type}
                </strong>
                <span style={{ color: "#94a3b8", fontSize: "0.85rem" }}>{alert.timestamp}</span>
              </div>
              <div style={{ fontSize: "0.95rem" }}>
                Source IP: <code style={{ background: "#0f172a", padding: "0.15rem 0.4rem", borderRadius: "4px" }}>{alert.src_ip}</code> — {alert.details}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
