import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Bell,
  Clock3,
  Cpu,
  Laptop,
  Maximize2,
  Menu,
  Moon,
  Network,
  Pause,
  Play,
  Plus,
  Printer,
  RefreshCw,
  Router,
  Search,
  Settings2,
  ShieldCheck,
  Smartphone,
  Square,
  Sun,
  Trash2,
  X,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import "./style.css";

const API = "/api";

const DEVICE_TYPE_LABELS = {
  router: "Router",
  computer: "Computer",
  phone: "Phone / Mobile",
  iot: "IoT / Media",
  printer: "Printer",
  unknown: "Unknown",
};

const STATUS_LABELS = {
  online: "Online",
  not_recently_seen: "Idle",
  offline: "Offline",
};

const STATUS_CLASS = {
  online: "online",
  not_recently_seen: "idle",
  offline: "offline",
};

function ipToNum(ip) {
  if (!ip) return 0;
  return ip.split(".").reduce((acc, part) => ((acc << 8) + (parseInt(part, 10) || 0)) >>> 0, 0);
}

function fmtTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function fmtDateTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function fmtDuration(sec) {
  if (sec === null || sec === undefined || Number.isNaN(sec)) return "—";
  if (sec < 60) return `${Number(sec).toFixed(1)}s`;
  return `${Math.floor(sec / 60)}m ${Math.round(sec % 60)}s`;
}

function DeviceIcon({ type, size = 16 }) {
  if (type === "router") return <Router size={size} />;
  if (type === "phone") return <Smartphone size={size} />;
  if (type === "printer") return <Printer size={size} />;
  if (type === "iot") return <Cpu size={size} />;
  if (type === "computer") return <Laptop size={size} />;
  return <Network size={size} />;
}

async function apiFetch(path, options = {}) {
  const res = await fetch(`${API}${path}`, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (body?.detail) msg = body.detail;
    } catch {}
    throw new Error(msg);
  }
  return res.json();
}

function ConfirmModal({ open, title, message, confirmLabel, onConfirm, onCancel }) {
  if (!open) return null;
  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="confirm-title" onClick={onCancel}>
      <div className="modal-card" style={{ maxWidth: 420 }} onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <h3 id="confirm-title">{title}</h3>
          <button type="button" className="icon-btn" aria-label="Close dialog" onClick={onCancel}>
            <X size={16} />
          </button>
        </div>
        <p className="muted" style={{ margin: 0, lineHeight: 1.5 }}>{message}</p>
        <div className="modal-actions">
          <button type="button" className="btn btn-ghost" onClick={onCancel}>Cancel</button>
          <button type="button" className="btn btn-danger" onClick={onConfirm}>{confirmLabel}</button>
        </div>
      </div>
    </div>
  );
}

function TopologyCanvas({ topology }) {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const dragRef = useRef(null);

  const layout = useMemo(() => {
    const nodes = topology?.nodes || [];
    const gw = nodes.find((n) => n.kind === "gateway") || nodes[0];
    const rest = nodes.filter((n) => !gw || n.id !== gw.id);
    const w = 860;
    const h = 420;
    const cx = w / 2;
    const cy = h / 2;
    const positioned = [];
    if (gw) positioned.push({ ...gw, x: cx, y: cy });
    const rx = Math.min(310, Math.max(190, rest.length * 44));
    const ry = 140;
    rest.forEach((n, i) => {
      const ang = (2 * Math.PI * i) / Math.max(rest.length, 1) - Math.PI / 2;
      positioned.push({ ...n, x: cx + Math.cos(ang) * rx, y: cy + Math.sin(ang) * ry });
    });
    const map = new Map(positioned.map((n) => [n.id, n]));
    const edges = (topology?.edges || []).map((e) => ({ a: map.get(e.from), b: map.get(e.to) })).filter((e) => e.a && e.b);
    return { w, h, positioned, edges };
  }, [topology]);

  return (
    <>
      <div className="topo-toolbar">
        <span className="muted small">
          {topology?.subnet ? `${topology.interface} · ${topology.subnet} · ${(topology.nodes || []).length} hosts on this network` : "Waiting for subnet data…"}
        </span>
        <div className="topo-controls">
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => setZoom((z) => Math.max(0.5, +(z - 0.15).toFixed(2)))} aria-label="Zoom out"><ZoomOut size={14} /></button>
          <span className="mono small muted">{Math.round(zoom * 100)}%</span>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => setZoom((z) => Math.min(2.2, +(z + 0.15).toFixed(2)))} aria-label="Zoom in"><ZoomIn size={14} /></button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => { setZoom(1); setPan({ x: 0, y: 0 }); }} aria-label="Reset view"><Maximize2 size={14} /></button>
        </div>
      </div>
      <div
        className="topo-viewport"
        onPointerDown={(e) => { dragRef.current = { x: e.clientX - pan.x, y: e.clientY - pan.y }; e.currentTarget.setPointerCapture(e.pointerId); }}
        onPointerMove={(e) => { if (dragRef.current) setPan({ x: e.clientX - dragRef.current.x, y: e.clientY - dragRef.current.y }); }}
        onPointerUp={() => { dragRef.current = null; }}
      >
        <svg className="topo-svg" viewBox={`0 0 ${layout.w} ${layout.h}`}>
          <g transform={`translate(${pan.x} ${pan.y}) translate(${layout.w / 2} ${layout.h / 2}) scale(${zoom}) translate(${-layout.w / 2} ${-layout.h / 2})`}>
            {layout.edges.map((e, i) => (
              <line key={i} className="topo-edge" x1={e.a.x} y1={e.a.y} x2={e.b.x} y2={e.b.y} strokeDasharray={e.b.status === "offline" ? "4 4" : undefined} />
            ))}
            {layout.positioned.map((n) => (
              <g key={n.id} transform={`translate(${n.x - 68} ${n.y - 28})`} opacity={n.status === "offline" ? 0.62 : 1}>
                <rect
                  width="136"
                  height="56"
                  rx="10"
                  className={`topo-box ${n.kind === "gateway" ? "topo-gw" : n.trust_status === "trusted" ? "topo-trusted" : n.trust_status === "unknown" ? "topo-unknown" : ""}`}
                />
                <text x="12" y="21" className="topo-title">{(n.label || "Host").slice(0, 18)}</text>
                <text x="12" y="36" className="topo-ip">{n.ip || "—"}</text>
                <text x="12" y="48" className="topo-sub">{n.kind === "gateway" ? "gateway" : STATUS_LABELS[n.status] || n.status}</text>
              </g>
            ))}
          </g>
        </svg>
      </div>
      <div className="topo-note">{topology?.relationship_note}</div>
    </>
  );
}

function App() {
  const [theme, setTheme] = useState(() => localStorage.getItem("netscope-theme") || "dark");
  const [tab, setTab] = useState("devices");
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [network, setNetwork] = useState(null);
  const [devices, setDevices] = useState([]);
  const [trusted, setTrusted] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [scans, setScans] = useState([]);
  const [topology, setTopology] = useState(null);
  const [config, setConfig] = useState(null);
  const [status, setStatus] = useState(null);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [typeFilter, setTypeFilter] = useState("all");
  const [trustFilter, setTrustFilter] = useState("all");
  const [sortBy, setSortBy] = useState("ip");
  const [sortDir, setSortDir] = useState("asc");
  const [alertFilter, setAlertFilter] = useState("active");
  const [bannerDismissedId, setBannerDismissedId] = useState(null);
  const [clearConfirm, setClearConfirm] = useState(false);
  const [removeTrustedTarget, setRemoveTrustedTarget] = useState(null);
  const [detail, setDetail] = useState(null);
  const [detailDraft, setDetailDraft] = useState({ custom_name: "", device_type: "unknown", trust_status: "unknown", notes: "" });
  const [trustedForm, setTrustedForm] = useState({ mac: "", custom_name: "", device_type: "computer", notes: "" });

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("netscope-theme", theme);
  }, [theme]);

  const loadAll = useCallback(async () => {
    try {
      const [net, devs, tr, al, sc, topo, cfg, st] = await Promise.all([
        apiFetch("/network").catch(() => null),
        apiFetch("/devices"),
        apiFetch("/trusted-devices"),
        apiFetch("/alerts"),
        apiFetch("/scans"),
        apiFetch("/topology"),
        apiFetch("/config"),
        apiFetch("/status"),
      ]);
      if (net) setNetwork(net);
      setDevices(devs);
      setTrusted(tr);
      setAlerts(al);
      setScans(sc);
      setTopology(topo);
      setConfig(cfg);
      setStatus(st);
      setError(null);
    } catch (err) {
      setError(err.message);
    }
  }, []);

  useEffect(() => {
    loadAll();
    const id = setInterval(loadAll, status?.running ? 1500 : 4000);
    return () => clearInterval(id);
  }, [loadAll, status?.running]);

  const unackAlerts = useMemo(() => alerts.filter((a) => !a.acknowledged), [alerts]);
  const visibleAlerts = useMemo(() => (alertFilter === "active" ? unackAlerts : alerts), [alertFilter, alerts, unackAlerts]);
  const bannerAlert = unackAlerts.find((a) => a.id !== bannerDismissedId) || null;

  const stats = useMemo(() => {
    const online = devices.filter((d) => d.status === "online").length;
    const offline = devices.filter((d) => d.status === "offline").length;
    const trustedCount = devices.filter((d) => d.trust_status === "trusted").length;
    const ports = devices.reduce((sum, d) => sum + (d.ports?.length || 0), 0);
    return { total: devices.length, online, offline, trustedCount, ports, alerts: unackAlerts.length };
  }, [devices, unackAlerts.length]);

  const filteredDevices = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = devices.filter((d) => {
      if (statusFilter !== "all" && d.status !== statusFilter) return false;
      if (typeFilter !== "all" && d.device_type !== typeFilter) return false;
      if (trustFilter !== "all" && d.trust_status !== trustFilter) return false;
      if (!q) return true;
      return [d.display_name, d.ip, d.mac, d.vendor, d.hostname].filter(Boolean).join(" ").toLowerCase().includes(q);
    });
    const dir = sortDir === "asc" ? 1 : -1;
    return [...list].sort((a, b) => {
      if (sortBy === "ip") return (ipToNum(a.ip) - ipToNum(b.ip)) * dir;
      if (sortBy === "ports") return ((a.ports?.length || 0) - (b.ports?.length || 0)) * dir;
      if (sortBy === "last_seen") return (new Date(a.last_seen).getTime() - new Date(b.last_seen).getTime()) * dir;
      const getVal = (x) => (sortBy === "name" ? x.display_name : x[sortBy] || "").toString().toLowerCase();
      return getVal(a).localeCompare(getVal(b)) * dir;
    });
  }, [devices, search, statusFilter, typeFilter, trustFilter, sortBy, sortDir]);

  const toggleSort = (col) => {
    if (sortBy === col) setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    else { setSortBy(col); setSortDir("asc"); }
  };

  const SortTh = ({ col, children }) => (
    <th className="sortable" onClick={() => toggleSort(col)}>
      <span className="sort-inner">
        {children}
        {sortBy === col && (sortDir === "asc" ? <ArrowUp size={11} /> : <ArrowDown size={11} />)}
      </span>
    </th>
  );

  const openDevice = async (dev) => {
    try {
      const full = await apiFetch(`/device/${encodeURIComponent(dev.id)}`);
      setDetail(full);
      setDetailDraft({
        custom_name: full.custom_name || "",
        device_type: full.device_type || "unknown",
        trust_status: full.trust_status || "unknown",
        notes: full.notes || "",
      });
    } catch (err) {
      setError(err.message);
    }
  };

  const saveDevice = async () => {
    if (!detail) return;
    try {
      const updated = await apiFetch(`/device/${encodeURIComponent(detail.id)}`, {
        method: "PATCH",
        body: JSON.stringify(detailDraft),
      });
      setDetail(updated);
      setNotice(`Saved changes for ${updated.display_name}.`);
      loadAll();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleToggleMonitor = async () => {
    if (!status) return;
    await apiFetch("/monitor", { method: "POST", body: JSON.stringify({ enabled: !status.monitor.enabled }) });
    loadAll();
  };

  const handleDeepScan = async () => {
    try {
      await apiFetch("/scan", { method: "POST" });
      loadAll();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleCancelScan = async () => {
    await apiFetch("/scan/cancel", { method: "POST" });
    loadAll();
  };

  const handleClearLogs = async () => {
    setClearConfirm(false);
    try {
      const res = await apiFetch("/scans", { method: "DELETE" });
      setNotice(`Cleared ${res.deleted_count} scan log entries.`);
      loadAll();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleResolveAlert = async (alertId, resolution) => {
    try {
      await apiFetch(`/alerts/${alertId}`, { method: "PATCH", body: JSON.stringify({ resolution }) });
      setNotice(`Alert marked as ${resolution}.`);
      loadAll();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleTrustSubmit = async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/trusted-devices", { method: "POST", body: JSON.stringify(trustedForm) });
      setTrustedForm({ mac: "", custom_name: "", device_type: "computer", notes: "" });
      setNotice("Trusted home device saved. It will auto-reconnect without alerts.");
      loadAll();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleConfirmRemoveTrusted = async () => {
    if (!removeTrustedTarget) return;
    const mac = removeTrustedTarget.mac;
    setRemoveTrustedTarget(null);
    try {
      await apiFetch(`/trusted-devices/${encodeURIComponent(mac)}`, { method: "DELETE" });
      setNotice(`Removed ${mac} from trusted devices.`);
      loadAll();
    } catch (err) {
      setError(err.message);
    }
  };

  const navItems = [
    { id: "devices", label: "Connected network", icon: Network, count: devices.length },
    { id: "trusted", label: "Trusted devices", icon: ShieldCheck, count: trusted.length },
    { id: "alerts", label: "Alerts", icon: AlertTriangle, count: unackAlerts.length, alert: unackAlerts.length > 0 },
    { id: "topology", label: "Topology", icon: Activity },
    { id: "history", label: "Scan history", icon: Clock3 },
    { id: "config", label: "Configuration", icon: Settings2 },
  ];

  const selectTab = (id) => {
    setTab(id);
    setDrawerOpen(false);
  };

  const lastScan = scans[0] || null;

  return (
    <div className="app">
      <header className="mobile-topbar">
        <button type="button" className="icon-btn" aria-label="Open navigation" onClick={() => setDrawerOpen(true)}>
          <Menu size={19} />
        </button>
        <div className="mobile-topbar-brand">
          <Network size={18} />
          <span>NetScope</span>
        </div>
        <button type="button" className="icon-btn" aria-label="View alerts" onClick={() => selectTab("alerts")}>
          <Bell size={18} />
          {unackAlerts.length > 0 && <span className="badge-dot">{unackAlerts.length}</span>}
        </button>
      </header>

      {drawerOpen && <div className="drawer-backdrop" onClick={() => setDrawerOpen(false)} />}

      <aside className={`sidebar ${drawerOpen ? "open" : ""}`}>
        <div className="brand">
          <div className="brand-icon"><Network size={20} /></div>
          <div className="brand-text">
            <b>NetScope</b>
            <small>LAN Intelligence</small>
          </div>
          <button type="button" className="icon-btn mobile-only" aria-label="Close navigation" onClick={() => setDrawerOpen(false)}>
            <X size={16} />
          </button>
        </div>

        <div className="nav-label">Monitoring</div>
        <nav className="nav-list" aria-label="Primary navigation">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${tab === item.id ? "active" : ""}`}
                onClick={() => selectTab(item.id)}
              >
                <Icon size={16} />
                <span className="label">{item.label}</span>
                {item.count !== undefined && (
                  <span className={`nav-count ${item.alert ? "nav-count-alert" : ""}`}>{item.count}</span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="side-section">
          <div className="nav-label">Appearance</div>
          <button
            type="button"
            className="theme-btn"
            onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          >
            {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
            <span>{theme === "dark" ? "Light mode" : "Dark mode"}</span>
          </button>
        </div>

        <div className="side-bottom">
          <strong><ShieldCheck size={14} /> Connected subnet only</strong>
          Shows online, idle, and offline hosts on your current subnet. Devices from other networks are hidden automatically.
        </div>
      </aside>

      <main className="main">
        <header className="page-header">
          <div>
            <div className="eyebrow">Network overview</div>
            <h1>{navItems.find((n) => n.id === tab)?.label}</h1>
            <p className="subtitle">
              {network
                ? `${network.interface} · ${network.subnet} · Gateway ${network.gateway || "none"}`
                : "Resolving active network target…"}
            </p>
          </div>
          <div className="header-actions">
            <span className={`live-pill ${status?.running ? "scanning" : status?.monitor?.enabled ? "" : "paused"}`}>
              <i className="dot" />
              {status?.running
                ? `Scanning ${status.progress}%`
                : status?.monitor?.enabled
                ? `Live · ${status.monitor.interval_seconds}s`
                : "Paused"}
            </span>
            <button type="button" className="icon-btn" aria-label={status?.monitor?.enabled ? "Pause live monitor" : "Resume live monitor"} onClick={handleToggleMonitor}>
              {status?.monitor?.enabled ? <Pause size={15} /> : <Play size={15} />}
            </button>
            <button type="button" className="icon-btn" aria-label="Refresh dashboard" onClick={loadAll}>
              <RefreshCw size={15} />
            </button>
            {status?.running ? (
              <button type="button" className="btn btn-danger" onClick={handleCancelScan}>
                <Square size={14} /> Cancel
              </button>
            ) : (
              <button type="button" className="btn btn-primary" onClick={handleDeepScan}>
                <Activity size={15} /> Deep scan
              </button>
            )}
          </div>
        </header>

        {(error || status?.monitor?.error) && (
          <div className="banner banner-error" role="alert">
            <div className="banner-text"><AlertTriangle size={16} /> <span>{error || status.monitor.error}</span></div>
            {error && <button type="button" className="icon-btn" aria-label="Dismiss error" onClick={() => setError(null)}><X size={15} /></button>}
          </div>
        )}

        {notice && (
          <div className="banner banner-info" role="status">
            <div className="banner-text"><ShieldCheck size={16} /> <span>{notice}</span></div>
            <button type="button" className="icon-btn" aria-label="Dismiss notice" onClick={() => setNotice(null)}><X size={15} /></button>
          </div>
        )}

        {bannerAlert && (
          <div className="banner banner-alert" role="status">
            <div className="banner-text">
              <AlertTriangle size={16} />
              <span><strong>Unknown device alert:</strong> {bannerAlert.message}</span>
            </div>
            <div className="banner-actions">
              <button type="button" className="btn btn-primary btn-sm" onClick={() => handleResolveAlert(bannerAlert.id, "trusted")}>
                Trust &amp; save
              </button>
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => selectTab("alerts")}>
                Review ({unackAlerts.length})
              </button>
              <button type="button" className="icon-btn" aria-label="Close notification" onClick={() => setBannerDismissedId(bannerAlert.id)}>
                <X size={14} />
              </button>
            </div>
          </div>
        )}

        {status?.running && (
          <section className="panel scan-progress">
            <div className="scan-top">
              <strong>Deep scan running ({status.progress}%)</strong>
              <span className="mono muted small">{fmtDuration(status.duration_seconds)}</span>
            </div>
            <div className="progress-track">
              <div className="progress-fill" style={{ width: `${status.progress}%` }} />
            </div>
            <div className="stage-grid">
              {Object.entries(status.stages || {}).map(([key, st]) => (
                <div key={key} className={`stage-chip st-${st.status}`}>
                  <b>{st.label}</b>
                  <small>{st.message || st.status}</small>
                </div>
              ))}
            </div>
          </section>
        )}

        {tab === "devices" && (
          <>
            <section className="stats-grid" aria-label="Network summary metrics">
              <div className="stat-card">
                <div className="stat-head"><span>On this network</span><Network size={14} /></div>
                <div className="stat-val">{stats.total}</div>
                <div className="stat-sub">{network?.subnet || "Current subnet"}</div>
              </div>
              <div className="stat-card">
                <div className="stat-head"><span>Online now</span><Activity size={14} /></div>
                <div className="stat-val">{stats.online}</div>
                <div className="stat-sub">Actively responding</div>
              </div>
              <div className="stat-card">
                <div className="stat-head"><span>Offline / idle</span><Clock3 size={14} /></div>
                <div className="stat-val">{stats.total - stats.online}</div>
                <div className="stat-sub">{stats.offline} offline on subnet</div>
              </div>
              <div className="stat-card">
                <div className="stat-head"><span>Trusted saved</span><ShieldCheck size={14} /></div>
                <div className="stat-val">{stats.trustedCount}</div>
                <div className="stat-sub">Auto-reconnect enabled</div>
              </div>
              <button type="button" className="stat-card stat-btn" onClick={() => selectTab("alerts")}>
                <div className="stat-head"><span>Unknown alerts</span><AlertTriangle size={14} /></div>
                <div className="stat-val">{stats.alerts}</div>
                <div className="stat-sub">Tap to review &amp; respond</div>
              </button>
              <div className="stat-card">
                <div className="stat-head"><span>Last deep scan</span><Cpu size={14} /></div>
                <div className="stat-val">{lastScan ? fmtTime(lastScan.started_at) : "None"}</div>
                <div className="stat-sub">{lastScan ? `${lastScan.status} · ${fmtDuration(lastScan.duration_seconds)}` : "Run a scan"}</div>
              </div>
            </section>

            {network?.local_host && (
              <section className="panel local-host-bar">
                <div className="local-host-left">
                  <div className="device-icon"><Laptop size={15} /></div>
                  <div>
                    <strong>{network.local_host.hostname}</strong> <span className="muted">· This host</span>
                    <div className="subtle small">
                      Showing all online, idle, and offline hosts on {network.subnet}. Devices from other networks are hidden.
                    </div>
                  </div>
                </div>
                <div className="local-host-right mono small">
                  <span>{network.interface}</span>
                  <span>·</span>
                  <span>{network.local_host.primary_ip || "—"}</span>
                </div>
              </section>
            )}

            <section className="panel">
              <div className="panel-head">
                <div>
                  <h2>Devices on {network?.subnet || "connected network"}</h2>
                  <p>Showing {filteredDevices.length} of {devices.length} hosts (online, idle, and offline).</p>
                </div>
                <label className="search-box">
                  <Search size={14} />
                  <input
                    type="search"
                    placeholder="Search name, IP, MAC, vendor"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                  />
                </label>
              </div>

              <div className="filter-bar">
                <select className="filter-select" aria-label="Filter by status" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
                  <option value="all">All statuses</option>
                  <option value="online">Online</option>
                  <option value="not_recently_seen">Idle</option>
                  <option value="offline">Offline</option>
                </select>
                <select className="filter-select" aria-label="Filter by type" value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
                  <option value="all">All types</option>
                  {Object.entries(DEVICE_TYPE_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                </select>
                <select className="filter-select" aria-label="Filter by trust" value={trustFilter} onChange={(e) => setTrustFilter(e.target.value)}>
                  <option value="all">All trust levels</option>
                  <option value="trusted">Trusted</option>
                  <option value="unknown">Unknown</option>
                  <option value="ignored">Ignored</option>
                </select>
              </div>

              <div className="desktop-table table-wrap">
                <table>
                  <thead>
                    <tr>
                      <SortTh col="name">Device</SortTh>
                      <SortTh col="ip">IP</SortTh>
                      <SortTh col="mac">MAC</SortTh>
                      <SortTh col="vendor">Vendor</SortTh>
                      <SortTh col="ports">Ports</SortTh>
                      <SortTh col="status">Status</SortTh>
                      <SortTh col="trust_status">Trust</SortTh>
                      <SortTh col="last_seen">Last seen</SortTh>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredDevices.length === 0 ? (
                      <tr><td colSpan={9} className="empty-cell">No devices recorded yet on {network?.subnet || "this network"}.</td></tr>
                    ) : (
                      filteredDevices.map((d) => (
                        <tr key={d.id} className="click-row" onClick={() => openDevice(d)}>
                          <td>
                            <div className="device-cell">
                              <div className={`device-icon ${d.is_gateway ? "gateway" : ""}`}>
                                <DeviceIcon type={d.device_type} />
                              </div>
                              <div>
                                <div className="device-title">{d.display_name}</div>
                                <div className="device-sub">{DEVICE_TYPE_LABELS[d.device_type] || "Unknown"}{d.is_gateway ? " · Gateway" : ""}{d.auto_reconnected ? " · Auto-reconnected" : ""}</div>
                              </div>
                            </div>
                          </td>
                          <td className="mono">{d.ip}</td>
                          <td className="mono muted">{d.mac || "—"}</td>
                          <td className="muted">{d.vendor || "Unknown"}</td>
                          <td className="mono muted">{d.ports?.length ? d.ports.slice(0, 3).join(", ") + (d.ports.length > 3 ? ` +${d.ports.length - 3}` : "") : "—"}</td>
                          <td>
                            <span className={`status-text ${STATUS_CLASS[d.status] || "idle"}`}>
                              {STATUS_LABELS[d.status] || d.status}
                            </span>
                          </td>
                          <td><span className={`trust-text ${d.trust_status}`}>{d.trust_status}</span></td>
                          <td className="mono muted">{fmtTime(d.last_seen)}</td>
                          <td>
                            <button type="button" className="btn btn-ghost btn-sm" onClick={(e) => { e.stopPropagation(); openDevice(d); }}>
                              Inspect
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>

              <div className="mobile-cards">
                {filteredDevices.length === 0 ? (
                  <div className="empty-cell">No devices recorded yet on this network.</div>
                ) : (
                  filteredDevices.map((d) => (
                    <div key={d.id} className="mobile-card">
                      <div className="mobile-card-top">
                        <div className="device-cell">
                          <div className={`device-icon ${d.is_gateway ? "gateway" : ""}`}><DeviceIcon type={d.device_type} /></div>
                          <div>
                            <div className="device-title">{d.display_name}</div>
                            <div className="device-sub mono">{d.ip}</div>
                          </div>
                        </div>
                        <span className={`status-text ${STATUS_CLASS[d.status] || "idle"}`}>
                          {STATUS_LABELS[d.status] || d.status}
                        </span>
                      </div>
                      <div className="mobile-card-grid">
                        <div><span>MAC</span><b className="mono">{d.mac || "—"}</b></div>
                        <div><span>Trust</span><b className={`trust-text ${d.trust_status}`}>{d.trust_status}</b></div>
                        <div><span>Vendor</span><b>{d.vendor || "Unknown"}</b></div>
                        <div><span>Last seen</span><b className="mono">{fmtTime(d.last_seen)}</b></div>
                      </div>
                      <div className="mobile-card-actions">
                        <button type="button" className="btn btn-ghost btn-sm" onClick={() => openDevice(d)}>Inspect</button>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </section>
          </>
        )}

        {tab === "trusted" && (
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2>Trusted home devices</h2>
                <p>Saved devices persist across disconnects and auto-reconnect without triggering unknown-device alerts.</p>
              </div>
            </div>
            <form className="inline-form" onSubmit={handleTrustSubmit}>
              <input className="form-input mono" required placeholder="MAC (aa:bb:cc:dd:ee:ff)" value={trustedForm.mac} onChange={(e) => setTrustedForm({ ...trustedForm, mac: e.target.value })} />
              <input className="form-input" required placeholder="Friendly name" value={trustedForm.custom_name} onChange={(e) => setTrustedForm({ ...trustedForm, custom_name: e.target.value })} />
              <select className="form-select" value={trustedForm.device_type} onChange={(e) => setTrustedForm({ ...trustedForm, device_type: e.target.value })}>
                {Object.entries(DEVICE_TYPE_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select>
              <button type="submit" className="btn btn-primary"><Plus size={15} /> Add trusted</button>
            </form>
            <div className="list-stack">
              {trusted.length === 0 ? (
                <div className="empty-cell">No trusted home devices saved yet.</div>
              ) : (
                trusted.map((t) => (
                  <div key={t.mac} className="list-row">
                    <div className="device-cell list-row-main">
                      <div className="device-icon"><DeviceIcon type={t.device_type} /></div>
                      <div>
                        <div className="device-title">{t.custom_name}</div>
                        <div className="device-sub mono">{t.mac} · Last IP: {t.last_known_ip || "—"} · Auto-reconnects: {t.auto_reconnect_count}</div>
                      </div>
                    </div>
                    <div className="list-row-actions">
                      <span className={`status-text ${STATUS_CLASS[t.current_status] || "offline"}`}>{STATUS_LABELS[t.current_status] || "Offline"}</span>
                      <button type="button" className="btn btn-ghost btn-sm" onClick={() => setRemoveTrustedTarget(t)}>
                        <Trash2 size={14} /> Remove
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </section>
        )}

        {tab === "alerts" && (
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2>Unknown device alerts</h2>
                <p>Alerts raised by unrecognized hosts on {network?.subnet || "your connected network"}.</p>
              </div>
              <div className="list-row-actions">
                <div className="seg-tabs">
                  <button type="button" className={`seg-tab ${alertFilter === "active" ? "active" : ""}`} onClick={() => setAlertFilter("active")}>Active ({unackAlerts.length})</button>
                  <button type="button" className={`seg-tab ${alertFilter === "all" ? "active" : ""}`} onClick={() => setAlertFilter("all")}>All ({alerts.length})</button>
                </div>
                {unackAlerts.length > 0 && (
                  <button type="button" className="btn btn-ghost btn-sm" onClick={async () => { await apiFetch("/alerts/acknowledge-all", { method: "POST" }); loadAll(); }}>
                    Acknowledge all
                  </button>
                )}
              </div>
            </div>
            <div className="list-stack">
              {visibleAlerts.length === 0 ? (
                <div className="empty-cell">No {alertFilter === "active" ? "active " : ""}alerts on this network.</div>
              ) : (
                visibleAlerts.map((a) => (
                  <div key={a.id} className="list-row">
                    <div className="list-row-main">
                      <div><strong>{a.message}</strong></div>
                      <div className="muted small mono">{fmtDateTime(a.created_at)} · {a.resolution}</div>
                    </div>
                    {!a.acknowledged && (
                      <div className="list-row-actions">
                        <button type="button" className="btn btn-primary btn-sm" onClick={() => handleResolveAlert(a.id, "trusted")}>Trust &amp; save</button>
                        <button type="button" className="btn btn-ghost btn-sm" onClick={() => handleResolveAlert(a.id, "ignored")}>Ignore</button>
                        <button type="button" className="btn btn-ghost btn-sm" onClick={() => handleResolveAlert(a.id, "dismissed")}>Dismiss</button>
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>
          </section>
        )}

        {tab === "topology" && (
          <section className="panel panel-body">
            <TopologyCanvas topology={topology} />
          </section>
        )}

        {tab === "history" && (
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2>Scan history</h2>
                <p>Past network scans made on this host. Clearing logs keeps saved devices intact.</p>
              </div>
              <button type="button" className="btn btn-danger btn-sm" disabled={scans.length === 0} onClick={() => setClearConfirm(true)}>
                <Trash2 size={14} /> Clear logs
              </button>
            </div>
            <div className="list-stack">
              {scans.length === 0 ? (
                <div className="empty-cell">Scan history is empty.</div>
              ) : (
                scans.map((s) => (
                  <div key={s.id} className="list-row">
                    <div className="list-row-main">
                      <div><strong>{fmtDateTime(s.started_at)}</strong></div>
                      <div className="muted small mono">{s.interface || "—"} · {s.subnet || "—"} · {fmtDuration(s.duration_seconds)}{s.error ? ` · ${s.error}` : ""}</div>
                    </div>
                    <div className="list-row-actions">
                      <span className={`status-text ${s.status === "completed" ? "online" : s.status === "running" ? "idle" : "offline"}`}>{s.status}</span>
                      <span className="mono muted small">{s.online_count} online</span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </section>
        )}

        {tab === "config" && (
          <section className="panel">
            <div className="panel-head">
              <div>
                <h2>Strict environment configuration</h2>
                <p>All {config?.required_keys?.length ?? 11} required variables validated at startup with zero silent fallbacks.</p>
              </div>
              <span className="status-text online"><ShieldCheck size={14} style={{ verticalAlign: "-2px", marginRight: 5 }} />Validated</span>
            </div>
            {config && (
              <div className="list-stack">
                {[
                  ["NETSCOPE_DB", config.db_path, "SQLite database path"],
                  ["NETSCOPE_HOST", config.host, "Bind address"],
                  ["NETSCOPE_PORT", String(config.port), "API port"],
                  ["NETSCOPE_ALLOWED_CIDR", config.allowed_cidr_mode === "auto" ? `auto → ${config.resolved_allowed_cidr}` : config.allowed_cidr, config.allowed_cidr_mode === "auto" ? "Explicit auto-detect mode (blank values rejected)" : "Authorized IPv4 subnet"],
                  ["NETSCOPE_INTERFACE", config.interface_mode === "auto" ? `auto → ${config.resolved_interface}` : config.interface_name, config.interface_mode === "auto" ? "Explicit auto-detect mode (blank values rejected)" : "Monitored Linux interface"],
                  ["NETSCOPE_SCAN_TIMEOUT", `${config.scan_timeout_seconds}s`, "Command timeout"],
                  ["NETSCOPE_LIVE_MONITOR", String(config.live_monitor_enabled), "Auto-start live presence monitor"],
                  ["NETSCOPE_MONITOR_INTERVAL", `${config.monitor_interval_seconds}s`, "Presence check cadence"],
                  ["NETSCOPE_INACTIVITY_TIMEOUT", `${config.inactivity_timeout_seconds}s`, "Idle time before marking device offline"],
                  ["NETSCOPE_MAX_MISSED_CHECKS", String(config.max_missed_checks), "Missed checks before marking device offline"],
                  ["NETSCOPE_CORS_ORIGINS", (config.cors_origins || []).join(", "), "Explicit allowed CORS origins"],
                ].map(([key, val, desc]) => (
                  <div key={key} className="list-row">
                    <div className="list-row-main">
                      <div className="mono"><strong>{key}</strong></div>
                      <div className="subtle small">{desc}</div>
                    </div>
                    <div className="mono config-val">{val}</div>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        <footer className="footer">
          <span>NetScope · Local Network Intelligence</span>
          <span>Connected subnet scoped · Strict environment validation</span>
        </footer>
      </main>

      {detail && (
        <div className="modal-backdrop" role="dialog" aria-modal="true" onClick={() => setDetail(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-head">
              <div>
                <h3>{detail.display_name}</h3>
                <div className="mono muted small">{detail.ip} · {detail.mac || "no MAC"} · {STATUS_LABELS[detail.status] || detail.status}</div>
              </div>
              <button type="button" className="icon-btn" aria-label="Close details" onClick={() => setDetail(null)}><X size={16} /></button>
            </div>

            <div className="modal-body">
              <div className="modal-section">
                <h4>Device profile</h4>
                <div className="field-row">
                  <label className="field-label" htmlFor="dev-name">Custom name</label>
                  <input id="dev-name" className="form-input full-width" value={detailDraft.custom_name} onChange={(e) => setDetailDraft({ ...detailDraft, custom_name: e.target.value })} placeholder={detail.hostname || detail.vendor || "Friendly name"} />
                </div>
                <div className="field-row">
                  <label className="field-label" htmlFor="dev-type">Device type</label>
                  <select id="dev-type" className="form-select full-width" value={detailDraft.device_type} onChange={(e) => setDetailDraft({ ...detailDraft, device_type: e.target.value })}>
                    {Object.entries(DEVICE_TYPE_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                  </select>
                </div>
                <div className="field-row">
                  <span className="field-label">Trust status</span>
                  <div className="trust-group">
                    {["trusted", "unknown", "ignored"].map((t) => (
                      <button
                        key={t}
                        type="button"
                        className={`trust-opt ${detailDraft.trust_status === t ? `active ${t}` : ""}`}
                        onClick={() => setDetailDraft({ ...detailDraft, trust_status: t })}
                      >
                        {t[0].toUpperCase() + t.slice(1)}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="field-row">
                  <label className="field-label" htmlFor="dev-notes">Notes</label>
                  <textarea id="dev-notes" className="form-textarea" value={detailDraft.notes} onChange={(e) => setDetailDraft({ ...detailDraft, notes: e.target.value })} />
                </div>
              </div>

              <div className="modal-section">
                <h4>Identity</h4>
                <div className="detail-row"><span>Vendor</span><b>{detail.vendor || "Unknown"}</b></div>
                <div className="detail-row"><span>Hostname</span><b className="mono">{detail.hostname || "—"}</b></div>
                <div className="detail-row"><span>First seen</span><b className="mono">{fmtDateTime(detail.first_seen)}</b></div>
                <div className="detail-row"><span>Last seen</span><b className="mono">{fmtDateTime(detail.last_seen)}</b></div>
              </div>

              {(detail.services || []).length > 0 && (
                <div className="modal-section">
                  <h4>Open services</h4>
                  <div className="service-list">
                    {detail.services.map((svc, idx) => (
                      <div key={idx} className="service-row mono">
                        <span>{svc.port}/{svc.protocol}</span>
                        <span className="muted">{svc.name} {svc.version}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {(detail.events || []).length > 0 && (
                <div className="modal-section">
                  <h4>Recent events</h4>
                  <div className="event-list">
                    {detail.events.slice(0, 8).map((ev) => (
                      <div key={ev.id} className="event-row">
                        <span><strong>{ev.event_type}</strong> · {ev.details}</span>
                        <small className="mono subtle">{fmtTime(ev.created_at)}</small>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="modal-actions">
              <button type="button" className="btn btn-ghost" onClick={() => setDetail(null)}>Close</button>
              <button type="button" className="btn btn-primary" onClick={saveDevice}>Save changes</button>
            </div>
          </div>
        </div>
      )}

      <ConfirmModal
        open={clearConfirm}
        title="Clear scan logs?"
        message="This permanently deletes scan history records. Your saved trusted home devices and discovered network devices will not be affected."
        confirmLabel="Clear logs"
        onConfirm={handleClearLogs}
        onCancel={() => setClearConfirm(false)}
      />

      <ConfirmModal
        open={Boolean(removeTrustedTarget)}
        title="Remove trusted device?"
        message={`Remove ${removeTrustedTarget?.custom_name || ""} (${removeTrustedTarget?.mac || ""}) from your home network trusted list? It will raise an alert if it connects again.`}
        confirmLabel="Remove"
        onConfirm={handleConfirmRemoveTrusted}
        onCancel={() => setRemoveTrustedTarget(null)}
      />
    </div>
  );
}

createRoot(document.getElementById("root")).render(<App />);