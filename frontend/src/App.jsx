
import { useEffect, useState } from "react";

import {
  ShieldCheck, LayoutDashboard, ScanSearch, History,
  FileText, Settings, Bell, Menu, X, Activity,
  Globe, AlertTriangle, CheckCircle, ArrowUpRight,
  LockKeyhole, ChevronRight, LogOut, Eye, EyeOff,
  User, Mail, RefreshCw
} from "lucide-react";

import {
  AreaChart, Area, XAxis, YAxis, Tooltip,
  ResponsiveContainer, CartesianGrid
} from "recharts";

import "./App.css";

const API = "http://localhost:5000";

const navigation = [
  { name: "Dashboard", icon: LayoutDashboard },
  { name: "URL Scanner", icon: ScanSearch },
  { name: "Scan History", icon: History },
  { name: "Reports", icon: FileText },
  { name: "Settings", icon: Settings }
];

function App() {
  const [user, setUser] = useState(null);
  const [checkingSession, setCheckingSession] = useState(true);

  const [active, setActive] = useState("Dashboard");
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const [authMode, setAuthMode] = useState("login");
  const [authName, setAuthName] = useState("");
  const [authEmail, setAuthEmail] = useState("");
  const [authPassword, setAuthPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [authError, setAuthError] = useState("");
  const [authLoading, setAuthLoading] = useState(false);

  const [url, setUrl] = useState("");
  const [scanResult, setScanResult] = useState(null);
  const [scanError, setScanError] = useState("");
  const [scanLoading, setScanLoading] = useState(false);

  const [history, setHistory] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState("");

  const token = () => sessionStorage.getItem("cmfToken");

  // VERIFY LOGIN SESSION

  useEffect(() => {
    const verifySession = async () => {
      const savedToken = token();

      if (!savedToken) {
        setUser(null);
        setCheckingSession(false);
        return;
      }

      try {
        const response = await fetch(`${API}/api/me`, {
          headers: {
            Authorization: `Bearer ${savedToken}`
          }
        });

        const data = await response.json();

        if (!response.ok) {
          throw new Error(data.message || "Session expired");
        }

        setUser(data.user);

        sessionStorage.setItem(
          "cmfUser",
          JSON.stringify(data.user)
        );

      } catch {
        sessionStorage.removeItem("cmfToken");
        sessionStorage.removeItem("cmfUser");
        setUser(null);
      } finally {
        setCheckingSession(false);
      }
    };

    verifySession();
  }, []);

  // LOGIN AND REGISTER

  const handleAuth = async (e) => {
    e.preventDefault();

    setAuthError("");
    setAuthLoading(true);

    try {
      const endpoint =
        authMode === "login" ? "login" : "register";

      const body =
        authMode === "login"
          ? {
              email: authEmail.trim(),
              password: authPassword
            }
          : {
              username: authName.trim(),
              email: authEmail.trim(),
              password: authPassword
            };

      const response = await fetch(
        `${API}/api/${endpoint}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json"
          },
          body: JSON.stringify(body)
        }
      );

      const data = await response.json();

      if (!response.ok) {
        throw new Error(data.message || "Authentication failed");
      }

      sessionStorage.setItem("cmfToken", data.token);
      sessionStorage.setItem(
        "cmfUser",
        JSON.stringify(data.user)
      );

      setUser(data.user);
      setAuthPassword("");
      setAuthName("");
      setAuthEmail("");
      setActive("Dashboard");
      setHistory([]);

    } catch (error) {
      setAuthError(
        error.message || "Unable to connect to backend."
      );
    } finally {
      setAuthLoading(false);
    }
  };

  // LOGOUT

  const handleLogout = () => {
    sessionStorage.removeItem("cmfToken");
    sessionStorage.removeItem("cmfUser");

    setUser(null);
    setHistory([]);
    setScanResult(null);
    setUrl("");
    setAuthMode("login");
    setAuthPassword("");
    setAuthError("");
    setHistoryError("");
    setScanError("");
  };

  // LOAD SCAN HISTORY

  const loadHistory = async () => {
    const savedToken = token();

    if (!savedToken) {
      setHistoryError("Please sign in again.");
      return;
    }

    setHistoryLoading(true);
    setHistoryError("");

    try {
      const response = await fetch(`${API}/api/history`, {
        headers: {
          Authorization: `Bearer ${savedToken}`
        }
      });

      const data = await response.json();

      if (response.status === 401) {
        handleLogout();
        throw new Error("Your session expired. Please sign in again.");
      }

      if (!response.ok) {
        throw new Error(data.message || "Could not load history");
      }

      setHistory(
        Array.isArray(data.history) ? data.history : []
      );

    } catch (error) {
      setHistoryError(error.message);
    } finally {
      setHistoryLoading(false);
    }
  };

  // AUTOMATICALLY LOAD HISTORY

  useEffect(() => {
    if (
      user &&
      (
        active === "Dashboard" ||
        active === "Scan History" ||
        active === "Reports"
      )
    ) {
      loadHistory();
    }
  }, [user, active]);

  // SCAN URL

  const handleScan = async (e) => {
    e.preventDefault();

    setScanError("");
    setScanResult(null);

    if (!url.trim()) {
      setScanError("Please enter a website URL.");
      return;
    }

    setScanLoading(true);

    try {
      const savedToken = token();

      if (!savedToken) {
        throw new Error("Please sign in again.");
      }

      const response = await fetch(`${API}/api/scan`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${savedToken}`
        },
        body: JSON.stringify({
          url: url.trim()
        })
      });

      const data = await response.json();

      if (response.status === 401) {
        handleLogout();
        throw new Error("Your session expired. Please sign in again.");
      }

      if (!response.ok) {
        throw new Error(data.message || "URL analysis failed");
      }

      if (!data.result) {
        throw new Error("The server returned an invalid result.");
      }

      setScanResult(data.result);

      // REFRESH SAVED HISTORY AFTER SCAN

      await loadHistory();

    } catch (error) {
      setScanError(error.message);
    } finally {
      setScanLoading(false);
    }
  };

  // DASHBOARD STATISTICS

  const totalScans = history.length;

  const suspiciousScans = history.filter(
    item =>
      item.scan_status === "Suspicious" ||
      item.scan_status === "High Risk"
  ).length;

  const highRiskScans = history.filter(
    item => item.scan_status === "High Risk"
  ).length;

  const safeScans = history.filter(
    item => item.scan_status === "Safe-looking"
  ).length;

  // SEVEN DAY CHART

  const chartData = [
    { day: "Mon", scans: 0 },
    { day: "Tue", scans: 0 },
    { day: "Wed", scans: 0 },
    { day: "Thu", scans: 0 },
    { day: "Fri", scans: 0 },
    { day: "Sat", scans: 0 },
    { day: "Sun", scans: 0 }
  ];

  history.forEach(item => {
    const scanDate = new Date(item.created_at);

    if (Number.isNaN(scanDate.getTime())) return;

    const today = new Date();

    const difference = Math.floor(
      (
        new Date(
          today.getFullYear(),
          today.getMonth(),
          today.getDate()
        ) -
        new Date(
          scanDate.getFullYear(),
          scanDate.getMonth(),
          scanDate.getDate()
        )
      ) / 86400000
    );

    if (difference >= 0 && difference < 7) {
      const index = 6 - difference;
      chartData[index].scans += 1;
    }
  });

  // LOADING SCREEN

  if (checkingSession) {
    return (
      <div className="auth-page">
        <div className="auth-card">
          <div className="auth-brand">
            <div className="brand-icon">
              <ShieldCheck size={32}/>
            </div>
            <h1>CHECK ME <span>FIRST</span></h1>
            <p>VERIFYING YOUR SESSION...</p>
          </div>
        </div>
      </div>
    );
  }

  // LOGIN / REGISTER PAGE

  if (!user) {
    return (
      <div className="auth-page">

        <div className="auth-orb orb-one"></div>
        <div className="auth-orb orb-two"></div>

        <div className="auth-card">

          <div className="auth-brand">
            <div className="brand-icon">
              <ShieldCheck size={32}/>
            </div>

            <h1>CHECK ME <span>FIRST</span></h1>

            <p>YOUR DIGITAL SECURITY COMMAND CENTRE</p>
          </div>

          <div className="auth-heading">
            <span className="eyebrow">SECURE ACCESS</span>

            <h2>
              {authMode === "login"
                ? "Welcome Back"
                : "Create Account"}
            </h2>

            <p>
              {authMode === "login"
                ? "Sign in to access your security dashboard."
                : "Create your account and start your security journey."}
            </p>
          </div>

          <form onSubmit={handleAuth}>

            {authMode === "register" && (
              <div className="auth-field">
                <label>USERNAME</label>

                <div className="auth-input-wrap">
                  <User size={17}/>

                  <input
                    type="text"
                    placeholder="Your username"
                    value={authName}
                    onChange={e => setAuthName(e.target.value)}
                    minLength={3}
                    maxLength={30}
                    required
                  />
                </div>
              </div>
            )}

            <div className="auth-field">
              <label>EMAIL ADDRESS</label>

              <div className="auth-input-wrap">
                <Mail size={17}/>

                <input
                  type="email"
                  placeholder="Enter your email"
                  value={authEmail}
                  onChange={e => setAuthEmail(e.target.value)}
                  required
                />
              </div>
            </div>

            <div className="auth-field">
              <label>PASSWORD</label>

              <div className="auth-input-wrap">
                <LockKeyhole size={17}/>

                <input
                  type={showPassword ? "text" : "password"}
                  placeholder="Enter your password"
                  value={authPassword}
                  onChange={e => setAuthPassword(e.target.value)}
                  minLength={8}
                  maxLength={72}
                  required
                />

                <button
                  type="button"
                  className="password-toggle"
                  onClick={() => setShowPassword(!showPassword)}
                >
                  {showPassword
                    ? <EyeOff size={17}/>
                    : <Eye size={17}/>}
                </button>
              </div>
            </div>

            {authError && (
              <div className="auth-error">
                <AlertTriangle size={16}/>
                {authError}
              </div>
            )}

            <button
              type="submit"
              className="gold-button auth-submit"
              disabled={authLoading}
            >
              {authLoading
                ? "PLEASE WAIT..."
                : authMode === "login"
                  ? "SIGN IN TO DASHBOARD"
                  : "CREATE MY ACCOUNT"}

              {!authLoading && <ArrowUpRight size={17}/>}
            </button>

          </form>

          <div className="auth-switch">
            {authMode === "login"
              ? "Don't have an account?"
              : "Already have an account?"}

            <button
              type="button"
              onClick={() => {
                setAuthMode(
                  authMode === "login" ? "register" : "login"
                );
                setAuthError("");
              }}
            >
              {authMode === "login"
                ? "Create account"
                : "Sign in"}
            </button>
          </div>

          <div className="auth-footer">
            <LockKeyhole size={13}/>
            SECURE ACCOUNT ACCESS
          </div>

        </div>

        <div className="auth-bottom">
          CHECK ME FIRST · VERSION 1.0.0
        </div>
      </div>
    );
  }

  // MAIN DASHBOARD

  const renderContent = () => {

    // URL SCANNER

    if (active === "URL Scanner") {
      return (
        <section>

          <div className="page-heading">
            <div>
              <span className="eyebrow">SECURITY TOOL</span>
              <h1>URL <span>Scanner</span></h1>
              <p>Check a website address for suspicious indicators.</p>
            </div>

            <div className="heading-icon">
              <ScanSearch size={28}/>
            </div>
          </div>

          <div className="scanner-box">

            <div className="scanner-icon">
              <ShieldCheck size={42}/>
            </div>

            <h2>Is this website suspicious?</h2>

            <p>
              Enter a URL to run our basic security checks.
            </p>

            <form onSubmit={handleScan}>

              <div className="url-input">
                <Globe size={20}/>

                <input
                  value={url}
                  onChange={e => setUrl(e.target.value)}
                  placeholder="https://example.com"
                />

                {url && (
                  <button
                    type="button"
                    className="clear-button"
                    onClick={() => {
                      setUrl("");
                      setScanResult(null);
                      setScanError("");
                    }}
                  >
                    <X size={17}/>
                  </button>
                )}
              </div>

              <button
                type="submit"
                className="gold-button scan-button"
                disabled={scanLoading}
              >
                {scanLoading
                  ? <RefreshCw size={18} className="spin-icon"/>
                  : <ScanSearch size={18}/>}

                {scanLoading ? "ANALYSING..." : "ANALYSE URL"}
              </button>

            </form>

            {scanError && (
              <div className="auth-error scan-error">
                <AlertTriangle size={17}/>
                {scanError}
              </div>
            )}

            {scanResult && (
              <div className="risk-result">

                <div className="risk-result-heading">
                  <div>
                    <span className="eyebrow">ANALYSIS RESULT</span>
                    <h3>{scanResult.status}</h3>
                  </div>

                  <div className="risk-score">
                    <strong>{scanResult.riskScore}</strong>
                    <small>/ 100</small>
                  </div>
                </div>

                <div className="risk-meter">
                  <div
                    className="risk-meter-fill"
                    style={{
                      width: `${Math.max(
                        0,
                        Math.min(100, Number(scanResult.riskScore) || 0)
                      )}%`
                    }}
                  />
                </div>

                <div className="result-url">
                  <Globe size={15}/>
                  {scanResult.url}
                </div>

                <h4>Detection details</h4>

                <ul className="reason-list">
                  {(scanResult.reasons || []).map((reason, index) => (
                    <li key={index}>
                      <AlertTriangle size={15}/>
                      {reason}
                    </li>
                  ))}
                </ul>

                <p className="result-disclaimer">
                  This is a basic rule-based assessment.
                  A low risk score does not prove a website is safe.
                </p>

                <button
                  className="gold-button"
                  onClick={() => setActive("Scan History")}
                >
                  View Scan History
                  <ArrowUpRight size={16}/>
                </button>

              </div>
            )}

            <div className="scanner-note">
              <LockKeyhole size={15}/>
              This tool checks URL characteristics only.
            </div>

          </div>

          <div className="info-card">
            <AlertTriangle size={21}/>

            <div>
              <b>Know the limitations</b>
              <p>
                This scanner does not use a live phishing database.
                Always verify suspicious websites independently.
              </p>
            </div>
          </div>

        </section>
      );
    }

    // SCAN HISTORY

    if (active === "Scan History") {
      return (
        <section>

          <div className="page-heading">
            <div>
              <span className="eyebrow">ACTIVITY CENTRE</span>
              <h1>Scan <span>History</span></h1>
              <p>Your saved URL analysis records.</p>
            </div>

            <button
              className="gold-button"
              onClick={loadHistory}
              disabled={historyLoading}
            >
              <RefreshCw
                size={16}
                className={historyLoading ? "spin-icon" : ""}
              />
              Refresh
            </button>
          </div>

          {historyLoading ? (
            <div className="empty-state">
              <RefreshCw size={35} className="spin-icon"/>
              <h2>Loading scan history...</h2>
            </div>
          ) : historyError ? (
            <div className="empty-state">
              <AlertTriangle size={40}/>
              <h2>Could not load history</h2>
              <p>{historyError}</p>
              <button className="gold-button" onClick={loadHistory}>
                Try Again
              </button>
            </div>
          ) : history.length === 0 ? (
            <div className="empty-state">
              <History size={48}/>
              <h2>No scan records yet</h2>
              <p>
                Your completed URL analyses will appear here.
              </p>

              <button
                className="gold-button"
                onClick={() => setActive("URL Scanner")}
              >
                Open URL Scanner
              </button>
            </div>
          ) : (
            <div className="history-list">

              {history.map(item => (
                <div className="history-item" key={item.id}>

                  <div className="history-icon">
                    <Globe size={21}/>
                  </div>

                  <div className="history-details">
                    <b>{item.target}</b>

                    <small>
                      {new Date(item.created_at).toLocaleString()}
                    </small>

                    <span>
                      Risk score: {item.risk_score}/100
                    </span>
                  </div>

                  <div className={
                    `history-status ${
                      item.scan_status === "High Risk"
                        ? "high-risk"
                        : item.scan_status === "Suspicious"
                          ? "suspicious"
                          : "safe-looking"
                    }`
                  }>
                    {item.scan_status}
                  </div>

                </div>
              ))}

            </div>
          )}

        </section>
      );
    }

    // REPORTS

    if (active === "Reports") {
      return (
        <section>

          <div className="page-heading">
            <div>
              <span className="eyebrow">DOCUMENT CENTRE</span>
              <h1>Security <span>Reports</span></h1>
              <p>Your scan overview.</p>
            </div>

            <div className="heading-icon">
              <FileText size={28}/>
            </div>
          </div>

          <div className="stats-grid">

            <div className="stat-card">
              <div className="stat-top">
                Total scans
                <ScanSearch/>
              </div>
              <h2>{totalScans}</h2>
              <small>Saved scan records</small>
            </div>

            <div className="stat-card">
              <div className="stat-top">
                Suspicious or high risk
                <AlertTriangle/>
              </div>
              <h2>{suspiciousScans}</h2>
              <small>Needs further checking</small>
            </div>

            <div className="stat-card">
              <div className="stat-top">
                High risk
                <Activity/>
              </div>
              <h2>{highRiskScans}</h2>
              <small>High risk indicators</small>
            </div>

          </div>

          <div className="info-card">
            <FileText size={21}/>
            <div>
              <b>Report summary</b>
              <p>
                These numbers are based on your saved URL
                analysis records. They are not verified threat counts.
              </p>
            </div>
          </div>

        </section>
      );
    }

    // SETTINGS

    if (active === "Settings") {
      return (
        <section>

          <div className="page-heading">
            <div>
              <span className="eyebrow">PREFERENCES</span>
              <h1>System <span>Settings</span></h1>
              <p>Your account information.</p>
            </div>

            <div className="heading-icon">
              <Settings size={28}/>
            </div>
          </div>

          <div className="settings-card">

            <div>
              <b>Application</b>
              <span>CHECK ME FIRST</span>
            </div>

            <div>
              <b>Username</b>
              <span>{user.username}</span>
            </div>

            <div>
              <b>Email</b>
              <span>{user.email}</span>
            </div>

            <div>
              <b>Theme</b>
              <span>Black + Gold</span>
            </div>

            <div>
              <b>Version</b>
              <span>1.0.0</span>
            </div>

            <div>
              <b>Scanner</b>
              <span>Basic URL analysis</span>
            </div>

          </div>

        </section>
      );
    }

    // DASHBOARD

    return (
      <section>

        <div className="welcome-row">
          <div>
            <span className="eyebrow">SECURITY OVERVIEW</span>

            <h1>
              Welcome back, <span>{user.username}</span>
            </h1>

            <p>Your digital security command centre.</p>
          </div>

          <div className="secure-badge">
            <span className="pulse-dot"></span>
            ACCOUNT VERIFIED
          </div>
        </div>

        <div className="stats-grid">

          <div className="stat-card">
            <div className="stat-top">
              Total Scans
              <ScanSearch/>
            </div>
            <h2>{totalScans}</h2>
            <small>Saved URL analyses</small>
          </div>

          <div className="stat-card">
            <div className="stat-top">
              Safe-looking
              <CheckCircle/>
            </div>
            <h2>{safeScans}</h2>
            <small>No basic indicators found</small>
          </div>

          <div className="stat-card">
            <div className="stat-top">
              Suspicious / High Risk
              <AlertTriangle/>
            </div>
            <h2>{suspiciousScans}</h2>
            <small>Needs further checking</small>
          </div>

          <div className="stat-card">
            <div className="stat-top">
              Account Status
              <Activity/>
            </div>
            <h2 className="online-text">ONLINE</h2>
            <small>Signed in successfully</small>
          </div>

        </div>

        <div className="dashboard-grid">

          <div className="panel chart-panel">
            <div className="panel-heading">
              <div>
                <h3>Scan Activity</h3>
                <p>Your recent seven-day scan activity</p>
              </div>

              <span className="gold-tag">SAVED DATA</span>
            </div>

            <div className="chart-area">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData}>

                  <defs>
                    <linearGradient
                      id="goldFill"
                      x1="0"
                      y1="0"
                      x2="0"
                      y2="1"
                    >
                      <stop
                        offset="0%"
                        stopColor="#d4af37"
                        stopOpacity={0.35}
                      />
                      <stop
                        offset="100%"
                        stopColor="#d4af37"
                        stopOpacity={0}
                      />
                    </linearGradient>
                  </defs>

                  <CartesianGrid
                    stroke="#252019"
                    vertical={false}
                  />

                  <XAxis
                    dataKey="day"
                    stroke="#777"
                    tickLine={false}
                  />

                  <YAxis
                    stroke="#777"
                    tickLine={false}
                    allowDecimals={false}
                  />

                  <Tooltip
                    contentStyle={{
                      background: "#151515",
                      border: "1px solid #70591e",
                      borderRadius: "8px",
                      color: "#fff"
                    }}
                  />

                  <Area
                    type="monotone"
                    dataKey="scans"
                    stroke="#d4af37"
                    strokeWidth={3}
                    fill="url(#goldFill)"
                  />

                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="panel quick-panel">
            <h3>Quick Actions</h3>
            <p>Access your security tools.</p>

            <button onClick={() => setActive("URL Scanner")}>
              <span className="action-icon">
                <ScanSearch/>
              </span>

              <span>
                <b>Scan a URL</b>
                <small>Analyse a website address</small>
              </span>

              <ChevronRight/>
            </button>

            <button onClick={() => setActive("Scan History")}>
              <span className="action-icon">
                <History/>
              </span>

              <span>
                <b>View History</b>
                <small>Your saved scan records</small>
              </span>

              <ChevronRight/>
            </button>

            <button onClick={() => setActive("Reports")}>
              <span className="action-icon">
                <FileText/>
              </span>

              <span>
                <b>View Reports</b>
                <small>Your scan overview</small>
              </span>

              <ChevronRight/>
            </button>

          </div>

        </div>

        <div className="bottom-panel">
          <div className="bottom-icon">
            <ShieldCheck size={29}/>
          </div>

          <div>
            <h3>Think before you click.</h3>
            <p>
              Check suspicious website addresses before visiting them.
            </p>
          </div>

          <button
            className="gold-button"
            onClick={() => setActive("URL Scanner")}
          >
            Open Scanner
            <ArrowUpRight size={17}/>
          </button>
        </div>

      </section>
    );
  };

  // MAIN LAYOUT

  return (
    <div className="dashboard">

      {sidebarOpen && (
        <div
          className="mobile-overlay"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      <aside className={`sidebar ${sidebarOpen ? "sidebar-open" : ""}`}>

        <div className="brand">

          <div className="brand-icon">
            <ShieldCheck size={28}/>
          </div>

          <div>
            <h2>CHECK ME</h2>
            <span>FIRST</span>
          </div>

          <button
            className="close-sidebar"
            onClick={() => setSidebarOpen(false)}
          >
            <X/>
          </button>

        </div>

        <div className="sidebar-label">
          MAIN MENU
        </div>

        <nav className="side-navigation">

          {navigation.map(item => {
            const Icon = item.icon;

            return (
              <button
                key={item.name}
                className={
                  active === item.name
                    ? "nav-item active"
                    : "nav-item"
                }
                onClick={() => {
                  setActive(item.name);
                  setSidebarOpen(false);
                }}
              >
                <Icon size={19}/>
                <span>{item.name}</span>

                {active === item.name && (
                  <div className="active-line"/>
                )}
              </button>
            );
          })}

        </nav>

        <div className="sidebar-bottom">

          <div className="protection-card">
            <ShieldCheck size={25}/>
            <b>Stay protected</b>
            <p>Check before you click.</p>
          </div>

          <div className="version">
            CHECK ME FIRST · v1.0.0
          </div>

        </div>

      </aside>

      <main className="main-content">

        <header className="topbar">

          <button
            className="menu-button"
            onClick={() => setSidebarOpen(true)}
          >
            <Menu/>
          </button>

          <div className="breadcrumb">
            <span>Workspace</span>
            <ChevronRight size={15}/>
            <b>{active}</b>
          </div>

          <div className="topbar-right">

            <button className="icon-button" title="Notifications">
              <Bell size={19}/>
              <span className="notification-dot"/>
            </button>

            <div className="user-profile">
              <div className="avatar">
                {user.username?.charAt(0).toUpperCase()}
              </div>

              <div>
                <b>{user.username}</b>
                <small>Personal workspace</small>
              </div>
            </div>

            <button
              className="logout-button"
              onClick={handleLogout}
              title="Logout"
            >
              <LogOut size={16}/>
              Logout
            </button>

          </div>

        </header>

        <div className="content-area">
          {renderContent()}

          <footer className="dashboard-footer">
            © 2026 CHECK ME FIRST · SECURE YOUR DIGITAL WORLD
          </footer>
        </div>

      </main>
    </div>
  );
}

export default App;
