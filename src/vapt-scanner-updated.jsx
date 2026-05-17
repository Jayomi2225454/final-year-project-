import { useState, useRef, useCallback } from "react";

const SEVERITY_CONFIG = {
  CRITICAL: { color: "#ff2d55", bg: "rgba(255,45,85,0.12)", border: "rgba(255,45,85,0.4)", icon: "💀", order: 0 },
  HIGH:     { color: "#ff6b00", bg: "rgba(255,107,0,0.12)",  border: "rgba(255,107,0,0.4)",  icon: "🔴", order: 1 },
  MEDIUM:   { color: "#ffd60a", bg: "rgba(255,214,10,0.12)", border: "rgba(255,214,10,0.4)", icon: "🟡", order: 2 },
  LOW:      { color: "#30d158", bg: "rgba(48,209,88,0.12)",  border: "rgba(48,209,88,0.4)",  icon: "🟢", order: 3 },
  INFO:     { color: "#0a84ff", bg: "rgba(10,132,255,0.12)", border: "rgba(10,132,255,0.4)", icon: "🔵", order: 4 },
};

const BACKEND_URL = import.meta.env.VITE_BACKEND_URL || (import.meta.env.PROD ? "" : "http://localhost:5001");

export default function VAPTScanner() {
  const [mode, setMode] = useState("paste");
  const [code, setCode] = useState("");
  const [fileName, setFileName] = useState("");
  const [uploadedFile, setUploadedFile] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [results, setResults] = useState(null);
  const [error, setError] = useState("");
  const [expandedId, setExpandedId] = useState(null);
  const [filterSev, setFilterSev] = useState("ALL");
  const [scanProgress, setScanProgress] = useState(0);
  const fileRef = useRef();
  const progressRef = useRef();

  const handleFile = (e) => {
    const file = e.target.files[0];
    if (!file) return;
    setFileName(file.name);
    setUploadedFile(file);
    const reader = new FileReader();
    reader.onload = (ev) => setCode(ev.target.result);
    reader.readAsText(file);
    setMode("upload");
  };

  const handleDrop = useCallback((e) => {
    e.preventDefault();
    const file = e.dataTransfer.files[0];
    if (!file) return;
    setFileName(file.name);
    setUploadedFile(file);
    const reader = new FileReader();
    reader.onload = (ev) => { setCode(ev.target.result); setMode("upload"); };
    reader.readAsText(file);
  }, []);

  const startScan = async () => {
    if (!code.trim()) { setError("Please provide some code or text to scan."); return; }
    setError("");
    setResults(null);
    setScanning(true);
    setScanProgress(0);
    setExpandedId(null);

    let prog = 0;
    progressRef.current = setInterval(() => {
      prog += Math.random() * 8;
      if (prog > 90) prog = 90;
      setScanProgress(Math.floor(prog));
    }, 300);

    try {
      let response;

      if (mode === "upload" && uploadedFile) {
        // Send as multipart form (file upload)
        const formData = new FormData();
        formData.append("file", uploadedFile);
        response = await fetch(`${BACKEND_URL}/api/scan/file`, {
          method: "POST",
          body: formData,
        });
      } else {
        // Send as JSON (pasted text)
        response = await fetch(`${BACKEND_URL}/api/scan/text`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ code, fileName: fileName || "untitled.txt" }),
        });
      }

      const contentType = response.headers.get("content-type") || "";
      const json = contentType.includes("application/json")
        ? await response.json()
        : null;

      if (!response.ok) {
        throw new Error(json?.error || "Scan failed. Please try again.");
      }

      if (!json?.data) {
        throw new Error("Backend returned an invalid scan response.");
      }

      clearInterval(progressRef.current);
      setScanProgress(100);
      setTimeout(() => { setScanning(false); setResults(json.data); }, 400);
    } catch (err) {
      clearInterval(progressRef.current);
      setScanning(false);
      setError(err.message || "Could not connect to backend. Make sure server is running on port 5001.");
    }
  };

  const reset = () => {
    setResults(null); setCode(""); setFileName(""); setUploadedFile(null);
    setError(""); setFilterSev("ALL"); setExpandedId(null); setMode("paste");
  };

  const filtered = results?.findings
    ?.filter(f => filterSev === "ALL" || f.severity === filterSev)
    ?.sort((a, b) => (SEVERITY_CONFIG[a.severity]?.order ?? 5) - (SEVERITY_CONFIG[b.severity]?.order ?? 5))
    || [];

  const riskColor = results ? (
    results.summary.risk_label === "Critical Risk" ? "#ff2d55" :
    results.summary.risk_label === "High Risk" ? "#ff6b00" :
    results.summary.risk_label === "Moderate Risk" ? "#ffd60a" :
    results.summary.risk_label === "Low Risk" ? "#30d158" : "#0a84ff"
  ) : "#30d158";

  return (
    <div style={{
      minHeight: "100vh", background: "#0a0a0f", color: "#e0e0e0",
      fontFamily: "'Courier New', 'Consolas', monospace", padding: "0", position: "relative", overflow: "hidden",
    }}>
      <div style={{ position: "fixed", inset: 0, zIndex: 0, backgroundImage: "linear-gradient(rgba(0,255,136,0.03) 1px, transparent 1px), linear-gradient(90deg, rgba(0,255,136,0.03) 1px, transparent 1px)", backgroundSize: "40px 40px", pointerEvents: "none" }} />
      <div style={{ position: "fixed", top: "-20vh", right: "-10vw", width: "60vw", height: "60vw", background: "radial-gradient(circle, rgba(0,255,136,0.04) 0%, transparent 70%)", zIndex: 0, pointerEvents: "none" }} />

      <div style={{ position: "relative", zIndex: 1, maxWidth: 900, margin: "0 auto", padding: "32px 20px 60px" }}>

        {/* Header */}
        <div style={{ textAlign: "center", marginBottom: 40 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "center", gap: 12, marginBottom: 8 }}>
            <span style={{ fontSize: 28 }}>🛡️</span>
            <h1 style={{ margin: 0, fontSize: "clamp(22px, 4vw, 32px)", fontWeight: 700, letterSpacing: "0.08em", textTransform: "uppercase", color: "#00ff88", textShadow: "0 0 20px rgba(0,255,136,0.4)", fontFamily: "'Courier New', monospace" }}>VAPT Security Scanner</h1>
          </div>
          <p style={{ margin: 0, color: "#666", fontSize: 13, letterSpacing: "0.15em", textTransform: "uppercase" }}>OWASP · Hardcoded Secrets · Prompt Injection · Malicious URLs</p>
          <div style={{ marginTop: 12, display: "flex", justifyContent: "center", gap: 8, flexWrap: "wrap" }}>
            {["OWASP Top 10", "Secrets Detection", "Prompt Injection", "Malicious URLs", "Code Analysis"].map(tag => (
              <span key={tag} style={{ padding: "3px 10px", borderRadius: 3, fontSize: 10, letterSpacing: "0.1em", border: "1px solid rgba(0,255,136,0.2)", color: "#00ff88", background: "rgba(0,255,136,0.05)", textTransform: "uppercase" }}>{tag}</span>
            ))}
          </div>
        </div>

        {!results ? (
          <div>
            {/* Mode Toggle */}
            <div style={{ display: "flex", gap: 0, marginBottom: 20, border: "1px solid #222", borderRadius: 6, overflow: "hidden", width: "fit-content" }}>
              {["paste", "upload"].map(m => (
                <button key={m} onClick={() => setMode(m)} style={{ padding: "10px 24px", background: mode === m ? "rgba(0,255,136,0.15)" : "transparent", color: mode === m ? "#00ff88" : "#555", border: "none", cursor: "pointer", fontSize: 12, letterSpacing: "0.1em", textTransform: "uppercase", fontFamily: "inherit", borderRight: m === "paste" ? "1px solid #222" : "none", transition: "all 0.2s" }}>
                  {m === "paste" ? "📋 Paste Code" : "📁 Upload File"}
                </button>
              ))}
            </div>

            {mode === "upload" && (
              <div onDrop={handleDrop} onDragOver={(e) => e.preventDefault()} onClick={() => fileRef.current.click()}
                style={{ border: "2px dashed #333", borderRadius: 8, padding: "48px 24px", textAlign: "center", cursor: "pointer", marginBottom: 20, transition: "border-color 0.2s", background: "rgba(0,255,136,0.02)" }}
                onMouseEnter={e => e.currentTarget.style.borderColor = "#00ff88"}
                onMouseLeave={e => e.currentTarget.style.borderColor = "#333"}
              >
                <input ref={fileRef} type="file" onChange={handleFile} style={{ display: "none" }} accept=".js,.jsx,.ts,.tsx,.py,.java,.php,.rb,.go,.c,.cpp,.cs,.env,.yaml,.yml,.json,.txt,.log,.html,.xml,.sh,.bash,.sql" />
                <div style={{ fontSize: 36, marginBottom: 12 }}>📂</div>
                <p style={{ margin: 0, color: "#555", fontSize: 13 }}>
                  {fileName ? <span style={{ color: "#00ff88" }}>✓ {fileName}</span> : "Drop file here or click to browse"}
                </p>
                <p style={{ margin: "8px 0 0", color: "#333", fontSize: 11 }}>.js .py .java .php .env .yaml .json .txt .log .sql and more</p>
              </div>
            )}

            {(mode === "paste" || (mode === "upload" && code)) && (
              <div style={{ position: "relative", marginBottom: 20 }}>
                <div style={{ position: "absolute", top: 0, left: 0, right: 0, background: "#111", borderRadius: "8px 8px 0 0", padding: "8px 16px", borderBottom: "1px solid #222", display: "flex", alignItems: "center", gap: 8 }}>
                  <div style={{ width: 10, height: 10, borderRadius: "50%", background: "#ff5f57" }} />
                  <div style={{ width: 10, height: 10, borderRadius: "50%", background: "#ffbd2e" }} />
                  <div style={{ width: 10, height: 10, borderRadius: "50%", background: "#28c840" }} />
                  <span style={{ marginLeft: 8, fontSize: 11, color: "#444" }}>{fileName || (mode === "paste" ? "untitled.txt" : "preview")}</span>
                </div>
                <textarea value={code} onChange={e => setCode(e.target.value)}
                  placeholder={"// Paste your code, config, or text here...\n// Supports: JS, Python, Java, .env, YAML, JSON, logs, and more\n\n// Example:\nconst API_KEY = 'sk-abc123supersecretkey';\nconst DB_URL = 'mysql://admin:password123@db.example.com/prod';"}
                  style={{ width: "100%", minHeight: 280, background: "#0d0d14", border: "1px solid #222", borderRadius: 8, color: "#c8e6c9", fontFamily: "inherit", fontSize: 13, padding: "48px 16px 16px", resize: "vertical", boxSizing: "border-box", outline: "none", lineHeight: 1.6 }}
                />
                <div style={{ position: "absolute", bottom: 12, right: 16, fontSize: 11, color: "#333" }}>
                  {code.length.toLocaleString()} chars · {code.split("\n").length} lines
                </div>
              </div>
            )}

            {error && (
              <div style={{ padding: "12px 16px", background: "rgba(255,45,85,0.1)", border: "1px solid rgba(255,45,85,0.3)", borderRadius: 6, color: "#ff2d55", fontSize: 13, marginBottom: 16 }}>⚠ {error}</div>
            )}

            <button onClick={startScan} disabled={scanning || !code.trim()} style={{ width: "100%", padding: "16px", background: scanning ? "#111" : "rgba(0,255,136,0.1)", border: `2px solid ${scanning ? "#333" : "#00ff88"}`, borderRadius: 8, color: scanning ? "#444" : "#00ff88", fontSize: 14, letterSpacing: "0.15em", textTransform: "uppercase", fontFamily: "inherit", cursor: scanning ? "not-allowed" : "pointer", fontWeight: 700, transition: "all 0.3s", boxShadow: scanning ? "none" : "0 0 20px rgba(0,255,136,0.1)" }}
              onMouseEnter={e => { if (!scanning && code.trim()) e.currentTarget.style.background = "rgba(0,255,136,0.2)"; }}
              onMouseLeave={e => { if (!scanning) e.currentTarget.style.background = "rgba(0,255,136,0.1)"; }}
            >
              {scanning ? (
                <span>
                  <span style={{ display: "inline-block", animation: "spin 1s linear infinite", marginRight: 8 }}>⟳</span>
                  Scanning... {scanProgress}%
                  <div style={{ height: 3, background: "#222", borderRadius: 2, marginTop: 10, overflow: "hidden" }}>
                    <div style={{ height: "100%", background: "#00ff88", borderRadius: 2, width: `${scanProgress}%`, transition: "width 0.3s", boxShadow: "0 0 8px #00ff88" }} />
                  </div>
                </span>
              ) : "⚡ Run Security Scan"}
            </button>
          </div>
        ) : (
          <div>
            {/* Risk Score */}
            <div style={{ background: "#0d0d14", border: `1px solid ${riskColor}44`, borderRadius: 12, padding: "24px", marginBottom: 24, textAlign: "center", boxShadow: `0 0 40px ${riskColor}15` }}>
              <div style={{ fontSize: 11, letterSpacing: "0.15em", textTransform: "uppercase", color: "#555", marginBottom: 8 }}>Overall Risk Assessment</div>
              <div style={{ fontSize: "clamp(36px, 8vw, 60px)", fontWeight: 700, color: riskColor, lineHeight: 1, textShadow: `0 0 30px ${riskColor}60` }}>
                {results.summary.risk_score}<span style={{ fontSize: "40%", color: "#444" }}>/100</span>
              </div>
              <div style={{ fontSize: 18, color: riskColor, marginTop: 6, letterSpacing: "0.1em" }}>{results.summary.risk_label}</div>
              <div style={{ display: "flex", justifyContent: "center", gap: "clamp(12px, 3vw, 32px)", marginTop: 20, flexWrap: "wrap" }}>
                {["critical","high","medium","low","info"].map(s => {
                  const cfg = SEVERITY_CONFIG[s.toUpperCase()];
                  return (
                    <div key={s} style={{ textAlign: "center" }}>
                      <div style={{ fontSize: "clamp(20px, 4vw, 28px)", fontWeight: 700, color: cfg.color }}>{results.summary[s] || 0}</div>
                      <div style={{ fontSize: 10, color: "#444", textTransform: "uppercase", letterSpacing: "0.1em" }}>{s}</div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Filter Bar */}
            <div style={{ display: "flex", gap: 10, marginBottom: 24, flexWrap: "wrap", alignItems: "center", background: "#0d0d14", padding: "12px 16px", borderRadius: 8, border: "1px solid #1e1e2e", boxShadow: "0 4px 12px rgba(0,0,0,0.2)" }}>
              <span style={{ fontSize: 12, color: "#888", textTransform: "uppercase", letterSpacing: "0.1em", fontWeight: 700 }}>Filter:</span>
              {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map(s => {
                const cfg = s === "ALL" ? { color: "#e0e0e0", bg: "rgba(255,255,255,0.1)", border: "rgba(255,255,255,0.2)" } : SEVERITY_CONFIG[s];
                const isActive = filterSev === s;
                return (
                  <button key={s} className="filter-btn" onClick={() => setFilterSev(s)} style={{ padding: "6px 14px", borderRadius: 6, fontSize: 11, letterSpacing: "0.08em", textTransform: "uppercase", fontFamily: "inherit", cursor: "pointer", background: isActive ? cfg.bg : "transparent", border: `1px solid ${isActive ? cfg.border : "#333"}`, color: isActive ? cfg.color : "#777", fontWeight: isActive ? 700 : 400, transition: "all 0.2s" }}
                  onMouseEnter={e => { if(!isActive) { e.currentTarget.style.borderColor = "#555"; e.currentTarget.style.color = "#aaa"; } }}
                  onMouseLeave={e => { if(!isActive) { e.currentTarget.style.borderColor = "#333"; e.currentTarget.style.color = "#777"; } }}
                  >
                    {s} {s !== "ALL" && results.summary[s.toLowerCase()] > 0 ? `(${results.summary[s.toLowerCase()]})` : ""}
                  </button>
                );
              })}
              <span style={{ marginLeft: "auto", fontSize: 12, color: "#00ff88", background: "rgba(0,255,136,0.1)", padding: "4px 10px", borderRadius: 4, border: "1px solid rgba(0,255,136,0.2)" }}>{filtered.length} finding{filtered.length !== 1 ? "s" : ""}</span>
            </div>

            {/* Findings */}
            {filtered.length === 0 ? (
              <div style={{ textAlign: "center", padding: "48px", color: "#30d158" }}>
                <div style={{ fontSize: 40, marginBottom: 12 }}>✅</div>
                <div>No findings for this severity level.</div>
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                {filtered.map(f => {
                  const cfg = SEVERITY_CONFIG[f.severity] || SEVERITY_CONFIG.INFO;
                  const isOpen = expandedId === f.id;
                  return (
                    <div key={f.id} style={{ background: isOpen ? cfg.bg : "#0d0d14", border: `1px solid ${isOpen ? cfg.border : "#1e1e2e"}`, borderRadius: 8, overflow: "hidden", cursor: "pointer", transition: "all 0.2s", boxShadow: isOpen ? `0 0 20px ${cfg.color}15` : "none" }} onClick={() => setExpandedId(isOpen ? null : f.id)}>
                      <div style={{ display: "flex", alignItems: "center", gap: 12, padding: "14px 16px" }}>
                        <span style={{ fontSize: 16 }}>{cfg.icon}</span>
                        <div style={{ padding: "2px 8px", borderRadius: 3, fontSize: 10, letterSpacing: "0.08em", textTransform: "uppercase", color: cfg.color, background: cfg.bg, border: `1px solid ${cfg.border}`, whiteSpace: "nowrap", fontWeight: 700 }}>{f.severity}</div>
                        <div style={{ flex: 1 }}>
                          <div style={{ fontWeight: 700, fontSize: 14, color: "#e0e0e0" }}>{f.title}</div>
                          <div style={{ fontSize: 11, color: "#555", marginTop: 2 }}>{f.category}{f.owasp ? ` · ${f.owasp}` : ""}{f.line ? ` · Line ${f.line}` : ""}</div>
                        </div>
                        <span style={{ color: "#333", fontSize: 14, transition: "transform 0.2s", transform: isOpen ? "rotate(180deg)" : "rotate(0)" }}>▼</span>
                      </div>
                      {isOpen && (
                        <div style={{ padding: "0 16px 16px", borderTop: `1px solid ${cfg.border}` }}>
                          {f.snippet && (
                            <div style={{ margin: "12px 0", padding: "10px 14px", background: "#08080f", border: "1px solid #1e1e2e", borderRadius: 6, fontSize: 12, color: "#ff6b9d", fontFamily: "inherit", wordBreak: "break-all", lineHeight: 1.5, overflowX: "auto" }}>
                              <span style={{ color: "#444", marginRight: 8 }}>// vulnerable code:</span><br />{f.snippet}
                            </div>
                          )}
                          <div style={{ marginTop: 12 }}>
                            <div style={{ fontSize: 11, color: "#555", textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: 6 }}>Risk Description</div>
                            <p style={{ margin: 0, fontSize: 13, color: "#aaa", lineHeight: 1.6 }}>{f.description}</p>
                          </div>
                          <div style={{ marginTop: 14 }}>
                            <div style={{ fontSize: 11, color: "#30d158", textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: 6 }}>🔧 Remediation</div>
                            <p style={{ margin: 0, fontSize: 13, color: "#aaa", lineHeight: 1.6, paddingLeft: 12, borderLeft: "2px solid #30d15840" }}>{f.remediation}</p>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}

            <button onClick={reset} style={{ marginTop: 32, width: "100%", padding: "14px", background: "transparent", border: "1px solid #333", borderRadius: 8, color: "#555", fontSize: 12, letterSpacing: "0.12em", textTransform: "uppercase", fontFamily: "inherit", cursor: "pointer", transition: "all 0.2s" }}
              onMouseEnter={e => { e.currentTarget.style.borderColor = "#555"; e.currentTarget.style.color = "#888"; }}
              onMouseLeave={e => { e.currentTarget.style.borderColor = "#333"; e.currentTarget.style.color = "#555"; }}
            >↩ Scan Another File</button>
          </div>
        )}
      </div>
      <style>{`@keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } } * { box-sizing: border-box; } ::-webkit-scrollbar { width: 6px; height: 6px; } ::-webkit-scrollbar-track { background: #0a0a0f; } ::-webkit-scrollbar-thumb { background: #222; border-radius: 3px; } textarea::placeholder { color: #2a2a3a; }`}</style>
    </div>
  );
}
