import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Ban,
  Check,
  CheckCircle2,
  CircleAlert,
  Clock3,
  Cpu,
  FileText,
  Filter,
  HelpCircle,
  Info,
  Laptop,
  Maximize2,
  Moon,
  Network,
  Pause,
  Play,
  Printer,
  RefreshCw,
  RotateCcw,
  Router,
  Search,
  Server,
  Shield,
  Smartphone,
  Square,
  Sun,
  Tag,
  Wifi,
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

const TRUST_LABELS = {
  trusted: "Trusted",
  unknown: "Unknown",
  ignored: "Ignored",
};

function ipToNum(ip) {
  if (!ip) return 0;
  return (
    ip
      .split(".")
      .reduce((acc, oct) => (acc << 8) + (parseInt(oct, 10) || 0), 0) >>> 0
  );
}

function fmtTime(v) {
  if (!v) return "—";
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? v : d.toLocaleString();
}

function fmtDuration(sec) {
  if (sec === null || sec === undefined) return "—";
  if (sec < 60) return `${sec.toFixed(1)}s`;
  const m = Math.floor(sec / 60);
  const s = Math.round(sec % 60);
  return `${m}m ${s}s`;
}

function DeviceTypeIcon({ type, size = 16 }) {
  switch (type) {
    case "router":
      return <Router size={size} />;
    case "computer":
      return <Laptop size={size} />;
    case "phone":
      return <Smartphone size={size} />;
    case "printer":
      return <Printer size={size} />;
    case "iot":
      return <Cpu size={size} />;
    default:
      return <HelpCircle size={size} />;
  }
}

function StatusPill({ status }) {
  if (status === "online") {
    return (
      <span className="pill status-online">
        <i className="dot" /> Online
      </span>
    );
  }
  if (status === "not_recently_seen") {
    return (
      <span
        className="pill status-stale"
        title="Missed the most recent presence check; may be sleeping"
      >
        <i className="dot" /> Not recently seen
      </span>
    );
  }
  return (
    <span className="pill status-offline">
      <i className="dot" /> Offline
    </span>
  );
}

function TrustPill({ trust }) {
  if (trust === "trusted") {
    return (
      <span className="pill trust-trusted">
        <Shield size={11} /> Trusted
      </span>
    );
  }
  if (trust === "ignored") {
    return (
      <span className="pill trust-ignored">
        <Ban size={11} /> Ignored
      </span>
    );
  }
  return <span className="pill trust-unknown">Unknown</span>;
}

function App() {
  const [theme, setTheme] = useState(() => localStorage.getItem("netscope_theme") || "dark");
  const [devices, setDevices] = useState([]);
  const [scans, setScans] = useState([]);
  const [network, setNetwork] = useState(null);
  const [topoData, setTopoData] = useState(null);
  const [status, setStatus] = useState({ running: false, stages: {}, progress: 0, monitor: null });
  const [tab, setTab] = useState("devices");
  const [initialLoading, setInitialLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState(null);
  const [error, setError] = useState("");
  const [selectedId, setSelectedId] = useState(null);
  const [selectedDetail, setSelectedDetail] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [typeFilter, setTypeFilter] = useState("all");
  const [vendorFilter, setVendorFilter] = useState("all");
  const [trustFilter, setTrustFilter] = useState("all");
  const [onlyNew, setOnlyNew] = useState(false);
  const [onlyPorts, setOnlyPorts] = useState(false);
  const [sortBy, setSortBy] = useState("ip");
  const [sortDir, setSortDir] = useState("asc");

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("netscope_theme", theme);
  }, [theme]);

  const apiGet = useCallback(async (path) => {
    const r = await fetch(API + path);
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.detail || `Request failed (${r.status})`);
    return data;
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const [d, s, n, st, tp] = await Promise.all([
        apiGet("/devices"),
        apiGet("/scans"),
        apiGet("/network").catch((e) => ({ _error: e.message })),
        apiGet("/status"),
        apiGet("/topology").catch(() => null),
      ]);
      setDevices(d);
      setScans(s);
      if (n && n._error) {
        setError(n._error);
      } else {
        setNetwork(n);
        setError("");
      }
      setStatus(st);
      if (tp) setTopoData(tp);
    } catch (e) {
      setError(e.message);
    } finally {
      setInitialLoading(false);
    }
  }, [apiGet]);

  const openDevice = useCallback(
    async (idOrIp, silent = false) => {
      setSelectedId(idOrIp);
      if (!silent) setDetailLoading(true);
      try {
        const detail = await apiGet(`/device/${encodeURIComponent(idOrIp)}`);
        setSelectedDetail(detail);
      } catch (e) {
        if (!silent) setError(e.message);
      } finally {
        if (!silent) setDetailLoading(false);
      }
    },
    [apiGet]
  );

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  // Keep open modal synced with live status & events
  useEffect(() => {
    if (!selectedId) return;
    openDevice(selectedId, true);
  }, [status.monitor?.last_check_at, selectedId, openDevice]);

  // Fast polling: 1.2s during deep scans, 2.5s when live monitor is active, 6s when paused
  const wasRunningRef = useRef(false);
  const monitorEnabled = status.monitor?.enabled ?? true;

  useEffect(() => {
    const intervalMs = status.running ? 1200 : monitorEnabled ? 2500 : 6000;
    const timer = setInterval(async () => {
      if (status.running) {
        try {
          const st = await apiGet("/status");
          setStatus(st);
          if (!st.running && wasRunningRef.current) {
            wasRunningRef.current = false;
            await refreshAll();
            if (st.last_status === "completed") {
              setNotice({ type: "success", text: "Network scan completed successfully." });
            } else if (st.last_status === "partial") {
              setNotice({
                type: "warning",
                text: "Scan finished with partial warnings. Check scan history for details.",
              });
            } else if (st.last_status === "cancelled") {
              setNotice({ type: "warning", text: "Network scan was cancelled." });
            } else if (st.last_status === "failed") {
              setNotice({ type: "error", text: st.error || "Network scan failed." });
            }
          }
        } catch {
          // ignore transient poll failures
        }
      } else {
        refreshAll();
      }
    }, intervalMs);
    wasRunningRef.current = Boolean(status.running);
    return () => clearInterval(timer);
  }, [status.running, monitorEnabled, apiGet, refreshAll]);

  async function startScan() {
    setBusy(true);
    setError("");
    setNotice(null);
    try {
      await apiGet("/health");
      const r = await fetch(API + "/scan", { method: "POST" });
      const j = await r.json();
      if (!r.ok) throw new Error(j.detail || "Unable to start scan");
      const st = await apiGet("/status");
      setStatus(st);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }

  async function cancelScan() {
    try {
      const r = await fetch(API + "/scan/cancel", { method: "POST" });
      const j = await r.json();
      if (!r.ok) throw new Error(j.detail || "Unable to cancel scan");
      setNotice({ type: "warning", text: "Cancellation requested — stopping active scanner..." });
    } catch (e) {
      setError(e.message);
    }
  }

  async function toggleMonitor() {
    try {
      const next = !monitorEnabled;
      const r = await fetch(API + "/monitor", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: next }),
      });
      const mon = await r.json();
      if (!r.ok) throw new Error(mon.detail || "Failed to update live monitor");
      setStatus((prev) => ({ ...prev, monitor: mon }));
      setNotice({
        type: next ? "success" : "warning",
        text: next
          ? `Live presence monitor resumed (every ${mon.interval_seconds}s).`
          : "Live presence monitor paused.",
      });
    } catch (e) {
      setError(e.message);
    }
  }

  async function updateDevice(deviceId, patch) {
    const r = await fetch(`${API}/device/${encodeURIComponent(deviceId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    });
    const j = await r.json();
    if (!r.ok) throw new Error(j.detail || "Failed to update device");
    setSelectedDetail(j);
    setDevices((prev) => prev.map((d) => (d.id === j.id ? { ...d, ...j } : d)));
    setNotice({ type: "success", text: `Updated ${j.display_name}` });
    return j;
  }

  const manufacturers = useMemo(() => {
    const set = new Set();
    devices.forEach((d) => {
      if (d.vendor) set.add(d.vendor);
    });
    return Array.from(set).sort((a, b) => a.localeCompare(b));
  }, [devices]);

  const summary = useMemo(() => {
    const total = devices.length;
    const online = devices.filter((d) => d.status === "online").length;
    const stale = devices.filter((d) => d.status === "not_recently_seen").length;
    const hardOffline = devices.filter((d) => d.status === "offline").length;
    const offline = stale + hardOffline;
    const newCount = devices.filter((d) => d.is_new).length;
    const withPorts = devices.filter((d) => (d.ports || []).length > 0).length;
    const totalPorts = devices.reduce((acc, d) => acc + (d.ports || []).length, 0);
    const lastSuccess = scans.find((s) => s.status === "completed" || s.status === "partial");
    return { total, online, offline, stale, hardOffline, newCount, withPorts, totalPorts, lastSuccess };
  }, [devices, scans]);

  const filteredDevices = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = devices.filter((d) => {
      if (q) {
        const haystack = [
          d.display_name,
          d.custom_name,
          d.hostname,
          d.ip,
          d.mac,
          d.vendor,
          d.os_guess,
        ]
          .filter(Boolean)
          .join(" ")
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      if (statusFilter !== "all" && d.status !== statusFilter) return false;
      if (typeFilter !== "all" && d.device_type !== typeFilter) return false;
      if (vendorFilter !== "all") {
        if (vendorFilter === "__unknown__" && d.vendor) return false;
        if (vendorFilter !== "__unknown__" && d.vendor !== vendorFilter) return false;
      }
      if (trustFilter !== "all" && d.trust_status !== trustFilter) return false;
      if (onlyNew && !d.is_new) return false;
      if (onlyPorts && !(d.ports || []).length) return false;
      return true;
    });

    const dir = sortDir === "asc" ? 1 : -1;
    return [...list].sort((a, b) => {
      if (sortBy === "ip") return (ipToNum(a.ip) - ipToNum(b.ip)) * dir;
      if (sortBy === "ports") return ((a.ports?.length || 0) - (b.ports?.length || 0)) * dir;
      if (sortBy === "last_seen") {
        return (new Date(a.last_seen || 0) - new Date(b.last_seen || 0)) * dir;
      }
      const val = (x) => {
        if (sortBy === "name") return (x.display_name || "").toLowerCase();
        if (sortBy === "mac") return (x.mac || "").toLowerCase();
        if (sortBy === "vendor") return (x.vendor || "zzz").toLowerCase();
        if (sortBy === "type") return (x.device_type || "").toLowerCase();
        if (sortBy === "status") return (x.status || "").toLowerCase();
        return "";
      };
      return val(a).localeCompare(val(b)) * dir;
    });
  }, [
    devices,
    query,
    statusFilter,
    typeFilter,
    vendorFilter,
    trustFilter,
    onlyNew,
    onlyPorts,
    sortBy,
    sortDir,
  ]);

  function toggleSort(col) {
    if (sortBy === col) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortBy(col);
      setSortDir("asc");
    }
  }

  function clearFilters() {
    setQuery("");
    setStatusFilter("all");
    setTypeFilter("all");
    setVendorFilter("all");
    setTrustFilter("all");
    setOnlyNew(false);
    setOnlyPorts(false);
  }

  const hasActiveFilters =
    query ||
    statusFilter !== "all" ||
    typeFilter !== "all" ||
    vendorFilter !== "all" ||
    trustFilter !== "all" ||
    onlyNew ||
    onlyPorts;

  const localHost = network?.local_host;
  const stageEntries = Object.entries(status.stages || {});
  const monitor = status.monitor;

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brandicon">
            <Network size={22} />
          </div>
          <div>
            <b>NetScope</b>
            <small>LOCAL NETWORK INTELLIGENCE</small>
          </div>
        </div>

        <div className="navlabel">MONITORING</div>
        {[
          ["devices", "Devices", Laptop],
          ["topology", "Topology", Network],
          ["history", "Scan history", Clock3],
        ].map(([id, label, Icon]) => (
          <button
            key={id}
            className={"nav " + (tab === id ? "active" : "")}
            onClick={() => setTab(id)}
          >
            <Icon size={17} />
            <span>{label}</span>
          </button>
        ))}

        <div className="side-section">
          <div className="navlabel">APPEARANCE</div>
          <button
            className="theme-btn"
            onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          >
            {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
            <span>{theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}</span>
          </button>
        </div>

        <div className="sidebottom">
          <Shield size={16} /> Private LAN scanner
          <br />
          <small>
            Restricted to the authorized local IPv4 subnet. Only scan networks you own or are
            authorized to assess.
          </small>
        </div>
      </aside>

      <main>
        <header>
          <div>
            <div className="eyebrow">NETWORK OVERVIEW</div>
            <h1>
              {tab === "devices"
                ? "Discovered devices"
                : tab === "topology"
                ? "Network topology"
                : "Scan history"}
            </h1>
            <p className="subtitle">
              {network?.interface
                ? `${network.interface} · ${network.subnet} · Gateway ${
                    network.gateway || "not detected"
                  }`
                : "Detecting network interface…"}
            </p>
          </div>

          <div className="actions">
            <span
              className={
                "live " +
                (status.running
                  ? "scanning"
                  : monitor?.enabled
                  ? monitor.running
                    ? "probing"
                    : ""
                  : "paused")
              }
              title={
                monitor?.last_check_at
                  ? `Last live check: ${fmtTime(monitor.last_check_at)}${
                      monitor.error ? ` · Error: ${monitor.error}` : ""
                    }`
                  : "Live presence monitor"
              }
            >
              <i />
              {status.running
                ? "Full scan running"
                : monitor?.enabled
                ? monitor.running
                  ? "Checking presence…"
                  : `Live · ${monitor.interval_seconds}s`
                : "Live paused"}
            </span>

            <button
              className="iconbtn"
              onClick={toggleMonitor}
              title={monitorEnabled ? "Pause live presence monitor" : "Resume live presence monitor"}
            >
              {monitorEnabled ? <Pause size={16} /> : <Play size={16} />}
            </button>

            <button className="iconbtn" onClick={refreshAll} title="Refresh data">
              <RefreshCw size={17} />
            </button>

            {status.running ? (
              <button
                className="cancelbtn"
                onClick={cancelScan}
                disabled={status.cancel_requested}
              >
                <Square size={15} />
                {status.cancel_requested ? "Cancelling…" : "Cancel scan"}
              </button>
            ) : (
              <button className="scanbtn" disabled={busy} onClick={startScan}>
                <Activity size={17} />
                {busy ? "Starting…" : "Deep scan"}
              </button>
            )}
          </div>
        </header>

        {error && (
          <div className="banner banner-error">
            <CircleAlert size={17} />
            <span>{error}</span>
          </div>
        )}

        {monitor?.error && !error && (
          <div className="banner banner-warning">
            <AlertTriangle size={17} />
            <span>Live presence monitor warning: {monitor.error}</span>
          </div>
        )}

        {notice && (
          <div className={`banner banner-${notice.type}`}>
            {notice.type === "success" ? (
              <CheckCircle2 size={17} />
            ) : notice.type === "warning" ? (
              <AlertTriangle size={17} />
            ) : (
              <CircleAlert size={17} />
            )}
            <span>{notice.text}</span>
            <button className="banner-close" onClick={() => setNotice(null)}>
              <X size={14} />
            </button>
          </div>
        )}

        {(status.running || status.last_status === "partial" || status.last_status === "failed") &&
          stageEntries.length > 0 && (
            <section className="scan-progress panel">
              <div className="scan-progress-top">
                <div>
                  <strong>
                    {status.running
                      ? `Deep scanning subnet — ${
                          status.stages?.[status.current_stage]?.label || "Initializing"
                        }`
                      : `Last deep scan: ${status.last_status}`}
                  </strong>
                  <small>
                    Started {fmtTime(status.started_at)} · Elapsed{" "}
                    {fmtDuration(status.duration_seconds)}
                    {status.finished_at ? ` · Finished ${fmtTime(status.finished_at)}` : ""}
                  </small>
                </div>
                <span className="mono">{status.progress || 0}%</span>
              </div>
              <div className="progress-track">
                <div
                  className={`progress-fill ${status.last_status || ""}`}
                  style={{ width: `${status.progress || 0}%` }}
                />
              </div>
              <div className="stage-grid">
                {stageEntries.map(([key, st]) => (
                  <div key={key} className={`stage-chip st-${st.status}`}>
                    <span className="stage-dot" />
                    <div>
                      <b>{st.label}</b>
                      <small>{st.message || st.status}</small>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}

        <section className="stats">
          <Stat
            icon={Laptop}
            label="Total devices"
            value={summary.total}
            note="External LAN hosts discovered"
          />
          <Stat
            icon={Wifi}
            label="Currently online"
            value={summary.online}
            note={
              monitor?.last_check_at
                ? `Live check ${fmtTime(monitor.last_check_at)}`
                : "Seen in latest check"
            }
          />
          <Stat
            icon={Clock3}
            label="Offline / unseen"
            value={summary.offline}
            note={`${summary.hardOffline} offline · ${summary.stale} not recently seen`}
          />
          <Stat
            icon={Tag}
            label="New devices"
            value={summary.newCount}
            note="Newly discovered hosts"
          />
          <Stat
            icon={Server}
            label="Devices with open ports"
            value={summary.withPorts}
            note={`${summary.totalPorts} open TCP ports total`}
          />
          <Stat
            icon={CheckCircle2}
            label="Last deep scan"
            value={
              summary.lastSuccess
                ? fmtTime(summary.lastSuccess.finished_at || summary.lastSuccess.started_at)
                : "Never"
            }
            note={
              summary.lastSuccess
                ? `${summary.lastSuccess.status} · ${fmtDuration(
                    summary.lastSuccess.duration_seconds
                  )}`
                : "Run Deep scan for ports & services"
            }
          />
        </section>

        {localHost && (
          <section className="local-host-card panel">
            <div className="local-host-head">
              <div className="local-host-title">
                <span className="deviceicon local">
                  <Laptop size={18} />
                </span>
                <div>
                  <div className="local-badges">
                    <strong>{localHost.hostname || "Local machine"}</strong>
                    <span className="pill pill-local">This device</span>
                  </div>
                  <small>
                    Local host interfaces on {network?.subnet} are consolidated here and excluded
                    from external device counts.
                  </small>
                </div>
              </div>
            </div>
            <div className="local-ifaces">
              {(localHost.subnet_interfaces || []).map((iface) => (
                <div key={`${iface.interface}-${iface.ip}`} className="local-iface-chip">
                  <span className="mono">
                    <b>{iface.interface}</b> · {iface.ip}
                  </span>
                  <small className="mono">
                    {iface.mac || "MAC unavailable"}
                    {iface.selected ? " · active scan interface" : " · same subnet"}
                  </small>
                </div>
              ))}
            </div>
          </section>
        )}

        {tab === "devices" && (
          <section className="panel">
            <div className="panelhead">
              <div>
                <h2>Network devices</h2>
                <p>
                  Showing {filteredDevices.length} of {devices.length} external LAN hosts. Online
                  presence updates automatically every {monitor?.interval_seconds || 15}s.
                </p>
              </div>
              <div className="search">
                <Search size={16} />
                <input
                  placeholder="Search name, IP, MAC, manufacturer…"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              </div>
            </div>

            <div className="filterbar">
              <div className="filter-group">
                <Filter size={14} className="muted-icon" />
                <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
                  <option value="all">All statuses</option>
                  <option value="online">Online</option>
                  <option value="not_recently_seen">Not recently seen</option>
                  <option value="offline">Offline</option>
                </select>
                <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
                  <option value="all">All device types</option>
                  {Object.entries(DEVICE_TYPE_LABELS).map(([k, lbl]) => (
                    <option key={k} value={k}>
                      {lbl}
                    </option>
                  ))}
                </select>
                <select value={vendorFilter} onChange={(e) => setVendorFilter(e.target.value)}>
                  <option value="all">All manufacturers</option>
                  <option value="__unknown__">Unknown manufacturer</option>
                  {manufacturers.map((m) => (
                    <option key={m} value={m}>
                      {m}
                    </option>
                  ))}
                </select>
                <select value={trustFilter} onChange={(e) => setTrustFilter(e.target.value)}>
                  <option value="all">All trust levels</option>
                  {Object.entries(TRUST_LABELS).map(([k, lbl]) => (
                    <option key={k} value={k}>
                      {lbl}
                    </option>
                  ))}
                </select>
              </div>

              <div className="filter-toggles">
                <button
                  className={"chip-toggle " + (onlyNew ? "active" : "")}
                  onClick={() => setOnlyNew((v) => !v)}
                >
                  New devices
                </button>
                <button
                  className={"chip-toggle " + (onlyPorts ? "active" : "")}
                  onClick={() => setOnlyPorts((v) => !v)}
                >
                  Has open ports
                </button>
                {hasActiveFilters && (
                  <button className="chip-reset" onClick={clearFilters}>
                    <RotateCcw size={12} /> Reset
                  </button>
                )}
              </div>
            </div>

            {initialLoading ? (
              <div className="skeleton-list">
                {[1, 2, 3, 4].map((n) => (
                  <div key={n} className="skeleton-row" />
                ))}
              </div>
            ) : (
              <div className="tablewrap">
                <table>
                  <thead>
                    <tr>
                      <SortHeader label="DEVICE" col="name" sortBy={sortBy} sortDir={sortDir} onSort={toggleSort} />
                      <SortHeader label="IP ADDRESS" col="ip" sortBy={sortBy} sortDir={sortDir} onSort={toggleSort} />
                      <SortHeader label="MAC ADDRESS" col="mac" sortBy={sortBy} sortDir={sortDir} onSort={toggleSort} />
                      <SortHeader label="MANUFACTURER" col="vendor" sortBy={sortBy} sortDir={sortDir} onSort={toggleSort} />
                      <SortHeader label="DEVICE TYPE" col="type" sortBy={sortBy} sortDir={sortDir} onSort={toggleSort} />
                      <SortHeader label="STATUS" col="status" sortBy={sortBy} sortDir={sortDir} onSort={toggleSort} />
                      <SortHeader label="OPEN PORTS" col="ports" sortBy={sortBy} sortDir={sortDir} onSort={toggleSort} />
                      <SortHeader label="LAST SEEN" col="last_seen" sortBy={sortBy} sortDir={sortDir} onSort={toggleSort} />
                    </tr>
                  </thead>
                  <tbody>
                    {filteredDevices.map((d) => (
                      <tr
                        key={d.id}
                        onClick={() => openDevice(d.id)}
                        className={
                          "clickrow " +
                          (d.trust_status === "ignored" ? "row-ignored " : "") +
                          (d.trust_status === "trusted" ? "row-trusted " : "")
                        }
                      >
                        <td>
                          <div className="devname">
                            <span className={"deviceicon " + (d.is_gateway ? "gateway" : "")}>
                              <DeviceTypeIcon type={d.device_type} size={16} />
                            </span>
                            <div>
                              <div className="devname-top">
                                <b>{d.display_name}</b>
                                {d.is_gateway && <span className="pill pill-gw">Gateway</span>}
                                {d.is_new && <span className="pill pill-new">New</span>}
                                <TrustPill trust={d.trust_status} />
                              </div>
                              <small>
                                {d.hostname && d.hostname !== d.display_name
                                  ? d.hostname
                                  : d.os_guess || "Hostname unknown"}
                              </small>
                            </div>
                          </div>
                        </td>
                        <td className="mono">{d.ip}</td>
                        <td className="mono">{d.mac || "Unknown"}</td>
                        <td>{d.vendor || "Unknown"}</td>
                        <td>{DEVICE_TYPE_LABELS[d.device_type] || "Unknown"}</td>
                        <td>
                          <StatusPill status={d.status} />
                        </td>
                        <td className="mono">
                          {(d.ports || []).length ? (
                            <span className="ports-cell" title={d.ports.join(", ")}>
                              {d.ports.slice(0, 5).join(", ")}
                              {d.ports.length > 5 ? ` +${d.ports.length - 5}` : ""}
                            </span>
                          ) : (
                            "—"
                          )}
                        </td>
                        <td>{fmtTime(d.last_seen)}</td>
                      </tr>
                    ))}
                    {!filteredDevices.length && (
                      <tr>
                        <td colSpan="8" className="empty">
                          {devices.length
                            ? "No devices match the current search or filters."
                            : "Waiting for live presence check or deep scan…"}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        )}

        {tab === "topology" && (
          <section className="panel">
            <div className="panelhead">
              <div>
                <h2>Discovered network topology</h2>
                <p>
                  {topoData?.relationship_note ||
                    "Logical subnet view of the gateway and discovered hosts. Connections represent shared subnet membership, not physical switch or AP links."}
                </p>
              </div>
            </div>
            <TopologyCanvas
              topology={topoData}
              devices={devices}
              network={network}
              onSelectNode={(id) => openDevice(id)}
            />
          </section>
        )}

        {tab === "history" && (
          <section className="panel">
            <div className="panelhead">
              <div>
                <h2>Deep scan history</h2>
                <p>Recent full discovery runs (ports, services, UPnP, mDNS), durations, and errors.</p>
              </div>
            </div>
            <div className="history">
              {scans.map((s) => (
                <div className="historyrow" key={s.id}>
                  <span className="historyicon">
                    <Activity size={18} />
                  </span>
                  <div className="historymain">
                    <b>
                      {s.subnet || "Network scan"} · {s.interface || "interface unknown"}
                    </b>
                    <small>
                      Started {fmtTime(s.started_at)}
                      {s.finished_at ? ` · Finished ${fmtTime(s.finished_at)}` : ""}
                      {s.duration_seconds !== null && s.duration_seconds !== undefined
                        ? ` · Duration ${fmtDuration(s.duration_seconds)}`
                        : ""}
                    </small>
                    {s.error && <small className="errortext">{s.error}</small>}
                  </div>
                  <div className="history-counts">
                    <strong>{s.device_count || 0} devices</strong>
                    {s.new_device_count > 0 && <small>+{s.new_device_count} new</small>}
                  </div>
                  <span className={`scan-status-pill st-${s.status}`}>{s.status}</span>
                </div>
              ))}
              {!scans.length && <div className="empty">No deep scan history yet.</div>}
            </div>
          </section>
        )}

        <footer>
          <span>NetScope v1.2 · Live LAN presence & deep discovery</span>
          <span>SQLite WAL persistence · Localhost binding</span>
        </footer>
      </main>

      {selectedId && (
        <DeviceDetailModal
          device={selectedDetail}
          loading={detailLoading}
          onClose={() => {
            setSelectedId(null);
            setSelectedDetail(null);
          }}
          onSave={updateDevice}
        />
      )}
    </div>
  );
}

function SortHeader({ label, col, sortBy, sortDir, onSort }) {
  const active = sortBy === col;
  return (
    <th onClick={() => onSort(col)} className="sortable">
      <span>
        {label}
        {active && (sortDir === "asc" ? <ArrowUp size={11} /> : <ArrowDown size={11} />)}
      </span>
    </th>
  );
}

function Stat({ icon: Icon, label, value, note }) {
  return (
    <div className="stat">
      <div className="stathead">
        <span>{label}</span>
        <Icon size={16} />
      </div>
      <b>{value}</b>
      <small>{note}</small>
    </div>
  );
}

function DetailRow({ label, value, mono = false }) {
  return (
    <div className="detail">
      <span>{label}</span>
      <b className={mono ? "mono" : ""}>{value || "Unknown"}</b>
    </div>
  );
}

function DeviceDetailModal({ device, loading, onClose, onSave }) {
  const [customName, setCustomName] = useState("");
  const [notes, setNotes] = useState("");
  const [deviceType, setDeviceType] = useState("unknown");
  const [saving, setSaving] = useState(false);
  const [saveErr, setSaveErr] = useState("");

  useEffect(() => {
    if (device) {
      setCustomName(device.custom_name || "");
      setNotes(device.notes || "");
      setDeviceType(device.device_type || "unknown");
      setSaveErr("");
    }
  }, [device?.id]);

  async function handleSave(patch) {
    if (!device) return;
    setSaving(true);
    setSaveErr("");
    try {
      await onSave(device.id, patch);
    } catch (e) {
      setSaveErr(e.message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="modalback" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <button className="close" onClick={onClose} aria-label="Close">
          <X size={20} />
        </button>

        {loading || !device ? (
          <div className="modal-loading">Loading device details…</div>
        ) : (
          <>
            <div className="modal-header">
              <span className={"deviceicon lg " + (device.is_gateway ? "gateway" : "")}>
                <DeviceTypeIcon type={device.device_type} size={22} />
              </span>
              <div>
                <div className="eyebrow">DEVICE INSPECTION</div>
                <h2>{device.display_name}</h2>
                <div className="modal-sub">
                  <span className="mono">{device.ip}</span>
                  <StatusPill status={device.status} />
                  <TrustPill trust={device.trust_status} />
                  {device.is_gateway && <span className="pill pill-gw">Gateway</span>}
                  {device.is_new && <span className="pill pill-new">New</span>}
                </div>
              </div>
            </div>

            {saveErr && (
              <div className="banner banner-error">
                <CircleAlert size={15} />
                <span>{saveErr}</span>
              </div>
            )}

            <div className="modal-sections">
              <section className="modal-section">
                <h3>1. Overview & Trust</h3>
                <div className="field-row">
                  <label>Custom device name</label>
                  <div className="inline-edit">
                    <input
                      value={customName}
                      onChange={(e) => setCustomName(e.target.value)}
                      placeholder={device.hostname || device.vendor || "Assign a friendly name"}
                      maxLength={100}
                    />
                    <button
                      disabled={saving}
                      onClick={() => handleSave({ custom_name: customName })}
                    >
                      <Check size={14} /> Save
                    </button>
                  </div>
                </div>

                <div className="field-row">
                  <label>Trust classification</label>
                  <div className="trust-selector">
                    {["trusted", "unknown", "ignored"].map((t) => (
                      <button
                        key={t}
                        disabled={saving}
                        className={
                          "trust-opt " +
                          (device.trust_status === t ? `active trust-${t}` : "")
                        }
                        onClick={() => handleSave({ trust_status: t })}
                      >
                        {TRUST_LABELS[t]}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="field-row">
                  <label>Device type</label>
                  <div className="inline-edit">
                    <select
                      value={deviceType}
                      onChange={(e) => {
                        setDeviceType(e.target.value);
                        handleSave({ device_type: e.target.value });
                      }}
                    >
                      {Object.entries(DEVICE_TYPE_LABELS).map(([k, lbl]) => (
                        <option key={k} value={k}>
                          {lbl}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                <DetailRow label="Operating system guess" value={device.os_guess || "Unknown"} />
                <DetailRow
                  label="Discovery sources"
                  value={(device.sources || []).join(", ") || "Unknown"}
                />
              </section>

              <section className="modal-section">
                <h3>2. Network identity</h3>
                <DetailRow label="IPv4 address" value={device.ip} mono />
                <DetailRow label="MAC address" value={device.mac || "Unknown"} mono />
                <DetailRow label="Hostname" value={device.hostname || "Unknown"} />
                <DetailRow label="Manufacturer" value={device.vendor || "Unknown"} />
                {device.upnp_info?.model_name && (
                  <DetailRow label="UPnP model" value={device.upnp_info.model_name} />
                )}
                {(device.previous_ips || []).length > 0 && (
                  <DetailRow
                    label="Previous IPs"
                    value={device.previous_ips.join(", ")}
                    mono
                  />
                )}
                {(device.previous_macs || []).length > 0 && (
                  <DetailRow
                    label="Previous MACs"
                    value={device.previous_macs.join(", ")}
                    mono
                  />
                )}
              </section>

              <section className="modal-section">
                <h3>3. Open ports and services</h3>
                {(device.services || []).length > 0 ? (
                  <div className="service-list">
                    {device.services.map((s) => (
                      <div className="service" key={`${s.port}-${s.name}`}>
                        <b className="mono">{s.port}/tcp</b>
                        <span>{s.name}</span>
                        <small>{s.version || "No version banner"}</small>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="muted">
                    No open ports recorded yet. Run a Deep scan to inspect the top 50 TCP ports.
                  </p>
                )}
              </section>

              <section className="modal-section">
                <h3>4. Discovery history</h3>
                <DetailRow label="First seen" value={fmtTime(device.first_seen)} />
                <DetailRow label="Last seen" value={fmtTime(device.last_seen)} />
                <DetailRow label="Last online" value={fmtTime(device.last_online_at)} />
                <DetailRow
                  label="Consecutive missed checks"
                  value={String(device.missed_scans ?? 0)}
                />
                {(device.events || []).length > 0 && (
                  <div className="event-log">
                    {device.events.slice(0, 10).map((ev) => (
                      <div key={ev.id} className="event-item">
                        <span className="event-type">{ev.event_type}</span>
                        <span className="event-msg">{ev.details}</span>
                        <small>{fmtTime(ev.created_at)}</small>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              <section className="modal-section">
                <h3>
                  <FileText size={14} /> 5. Notes
                </h3>
                <textarea
                  rows={3}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Add notes about this device, physical location, or owner..."
                  maxLength={2000}
                />
                <div className="notes-actions">
                  <button disabled={saving} onClick={() => handleSave({ notes })}>
                    <Check size={14} /> Save notes
                  </button>
                </div>
              </section>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function TopologyCanvas({ topology, devices, network, onSelectNode }) {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const dragRef = useRef({ active: false, startX: 0, startY: 0, origX: 0, origY: 0, moved: false });

  const nodes = topology?.nodes || [];
  const gwNode = nodes.find((n) => n.kind === "gateway");
  const childNodes = nodes.filter((n) => n.kind !== "gateway");

  const width = 960;
  const cols = Math.max(3, Math.min(6, Math.ceil(Math.sqrt(Math.max(1, childNodes.length)))));
  const cellW = 165;
  const cellH = 128;
  const topY = 78;
  const startGridY = 225;
  const rows = Math.max(1, Math.ceil(childNodes.length / cols));
  const height = Math.max(430, startGridY + rows * cellH + 40);

  const positionedChildren = childNodes.map((node, idx) => {
    const r = Math.floor(idx / cols);
    const c = idx % cols;
    const rowCount = r === rows - 1 ? childNodes.length - r * cols : cols;
    const rowWidth = (rowCount - 1) * cellW;
    const x = width / 2 - rowWidth / 2 + c * cellW;
    const y = startGridY + r * cellH;
    return { ...node, x, y };
  });

  function fitView() {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  }

  function handleMouseDown(e) {
    if (e.button !== 0) return;
    dragRef.current = {
      active: true,
      startX: e.clientX,
      startY: e.clientY,
      origX: pan.x,
      origY: pan.y,
      moved: false,
    };
  }

  function handleMouseMove(e) {
    if (!dragRef.current.active) return;
    const dx = e.clientX - dragRef.current.startX;
    const dy = e.clientY - dragRef.current.startY;
    if (Math.abs(dx) > 4 || Math.abs(dy) > 4) {
      dragRef.current.moved = true;
    }
    setPan({ x: dragRef.current.origX + dx, y: dragRef.current.origY + dy });
  }

  function handleMouseUp() {
    dragRef.current.active = false;
  }

  function handleWheel(e) {
    e.preventDefault();
    const delta = e.deltaY < 0 ? 0.1 : -0.1;
    setZoom((z) => Math.min(2.2, Math.max(0.5, Number((z + delta).toFixed(2)))));
  }

  if (!devices.length && !gwNode?.ip) {
    return <div className="empty">Waiting for network discovery to populate topology.</div>;
  }

  return (
    <div className="topo-wrap">
      <div className="topo-toolbar">
        <div className="topo-legend">
          <span><i className="leg-dot online" /> Online</span>
          <span><i className="leg-dot stale" /> Not recently seen</span>
          <span><i className="leg-dot offline" /> Offline</span>
          <span><i className="leg-dot new" /> New</span>
          <span><i className="leg-dot trusted" /> Trusted</span>
        </div>
        <div className="topo-controls">
          <button onClick={() => setZoom((z) => Math.max(0.5, Number((z - 0.15).toFixed(2))))} title="Zoom out">
            <ZoomOut size={15} />
          </button>
          <span className="mono">{Math.round(zoom * 100)}%</span>
          <button onClick={() => setZoom((z) => Math.min(2.2, Number((z + 0.15).toFixed(2))))} title="Zoom in">
            <ZoomIn size={15} />
          </button>
          <button onClick={fitView} title="Fit to screen">
            <Maximize2 size={15} /> Fit
          </button>
        </div>
      </div>

      <div
        className="topo-viewport"
        onMouseDown={handleMouseDown}
        onMouseMove={handleMouseMove}
        onMouseUp={handleMouseUp}
        onMouseLeave={handleMouseUp}
        onWheel={handleWheel}
      >
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="topo-svg"
          style={{
            transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
          }}
        >
          {positionedChildren.map((child) => {
            const midY = topY + 62;
            const path = `M ${width / 2} ${topY + 34} L ${width / 2} ${midY} L ${child.x} ${midY} L ${child.x} ${child.y - 36}`;
            return (
              <path
                key={`edge-${child.id}`}
                d={path}
                className={`topo-edge ${child.status === "online" ? "online" : "offline"}`}
              />
            );
          })}

          {network?.subnet && (
            <g transform={`translate(${width / 2}, ${topY + 62})`}>
              <rect x="-78" y="-12" width="156" height="22" rx="11" className="topo-subnet-pill" />
              <text textAnchor="middle" y="3" className="topo-subnet-text">
                {network.subnet} (inferred)
              </text>
            </g>
          )}

          {gwNode && (
            <g
              transform={`translate(${width / 2}, ${topY})`}
              className="topo-node-g gateway"
              onClick={() => {
                if (!dragRef.current.moved && gwNode.id !== "gateway") onSelectNode(gwNode.id);
              }}
            >
              <rect
                x="-82"
                y="-34"
                width="164"
                height="68"
                rx="12"
                className={`topo-box gateway ${gwNode.status}`}
              />
              <circle
                cx="66"
                cy="-20"
                r="5"
                className={`topo-status-dot ${gwNode.status}`}
              />
              <text textAnchor="middle" y="-6" className="topo-title">
                {gwNode.label || "Gateway"}
              </text>
              <text textAnchor="middle" y="12" className="topo-ip">
                {gwNode.ip || "Gateway IP unknown"}
              </text>
              <text textAnchor="middle" y="25" className="topo-sub">
                Router / Default Gateway
              </text>
            </g>
          )}

          {positionedChildren.map((node) => {
            const label =
              node.label.length > 19 ? node.label.slice(0, 18) + "…" : node.label;
            return (
              <g
                key={node.id}
                transform={`translate(${node.x}, ${node.y})`}
                className="topo-node-g"
                onClick={() => {
                  if (!dragRef.current.moved) onSelectNode(node.id);
                }}
              >
                <rect
                  x="-72"
                  y="-36"
                  width="144"
                  height="74"
                  rx="10"
                  className={`topo-box ${node.status} trust-${node.trust_status} ${
                    node.is_new ? "is-new" : ""
                  }`}
                />
                <circle
                  cx="56"
                  cy="-22"
                  r="4.5"
                  className={`topo-status-dot ${node.status}`}
                />
                {node.is_new && (
                  <g transform="translate(-54, -24)">
                    <rect x="-12" y="-8" width="28" height="14" rx="4" className="topo-new-tag" />
                    <text x="2" y="2" textAnchor="middle" className="topo-new-text">
                      NEW
                    </text>
                  </g>
                )}
                <text textAnchor="middle" y="-4" className="topo-title">
                  {label}
                </text>
                <text textAnchor="middle" y="13" className="topo-ip">
                  {node.ip}
                </text>
                <text textAnchor="middle" y="27" className="topo-sub">
                  {DEVICE_TYPE_LABELS[node.device_type] || "Unknown"}
                  {node.ports?.length ? ` · ${node.ports.length}p` : ""}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="topo-footnote">
        <Info size={14} />
        <span>
          Drag to pan, scroll or use buttons to zoom. Local host interfaces (
          {(network?.local_host?.subnet_interfaces || [])
            .map((i) => `${i.interface}: ${i.ip}`)
            .join(", ") || "none"}
          ) are displayed separately in the "This device" panel above.
        </span>
      </div>
    </div>
  );
}

createRoot(document.getElementById("root")).render(<App />);