import {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type CSSProperties,
  type ReactNode,
} from "react";
import { AnimatePresence, MotionConfig, motion, useAnimate } from "motion/react";
import {
  ArrowLeft,
  ArrowUpRight,
  Bell,
  CheckCircle2,
  Cpu,
  Database,
  History,
  LayoutDashboard,
  Link2,
  ListChecks,
  MessageSquareWarning,
  Moon,
  Palette,
  Plus,
  ScanSearch,
  Search,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Trash2,
  Upload,
  X,
  type LucideIcon,
} from "lucide-react";

type View = "dashboard" | "url" | "message" | "history" | "models" | "settings";
type Theme = "light" | "dark";

interface Stats {
  total_scans: number;
  high_risk: number;
  medium_risk: number;
  low_risk: number;
  average_score?: number | null;
  last_scan_at?: string | null;
  by_type?: { url?: number; message?: number; image?: number };
}

interface Health {
  status: string;
  ocr_available: boolean;
  ocr_engine: string;
  ml_available: boolean;
  database_ready: boolean;
}

interface ScanItem {
  id: number;
  scan_type: string;
  target_preview: string;
  score: number;
  ml_score?: number | null;
  risk_category: string;
  indicators_count: number;
  summary: string;
  created: string;
}

export interface PhishGuardDashboardProps {
  onBackToLanding?: () => void;
  theme?: Theme;
  onThemeChange?: (t: Theme) => void;
}

const E_OUT: [number, number, number, number] = [0.22, 1, 0.36, 1];
const E_INOUT: [number, number, number, number] = [0.65, 0, 0.35, 1];

const ACCENTS = [
  { id: "#1d7347", label: "Forest", hex: "#1d7347" },
  { id: "#1f4fa8", label: "Ocean", hex: "#1f4fa8" },
  { id: "#0f766e", label: "Teal", hex: "#0f766e" },
  { id: "#b1491d", label: "Ember", hex: "#b1491d" },
];

const NAV_GROUPS: { id: string; label: string; items: { id: View; label: string; icon: LucideIcon }[] }[] = [
  {
    id: "menu",
    label: "Security Console",
    items: [
      { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
      { id: "url", label: "URL & Batch", icon: Link2 },
      { id: "message", label: "Message & OCR", icon: MessageSquareWarning },
      { id: "history", label: "Scan History", icon: History },
      { id: "models", label: "Models & Brands", icon: Cpu },
    ],
  },
  {
    id: "general",
    label: "Preferences",
    items: [{ id: "settings", label: "Settings", icon: Settings }],
  },
];

const STYLE = `
.fy-root{
  --fy-950:color-mix(in srgb,var(--fy-a) 46%,#000);--fy-800:color-mix(in srgb,var(--fy-a) 76%,#000);
  --fy-700:var(--fy-a);--fy-600:color-mix(in oklab,var(--fy-a) 86%,#fff);
  --fy-400:color-mix(in oklab,var(--fy-a) 60%,#fff);--fy-100:color-mix(in oklab,var(--fy-a) 13%,#fff);
  --background:#e9ebe9;--muted:#f5f6f5;--card:#fdfdfc;--card-foreground:#131a15;--foreground:#131a15;
  --muted-foreground:#646d67;--border:#e3e7e4;--ring:var(--fy-600);
  --fy-faint:#6c756f;--fy-hatch:#8d9a92;--fy-text:var(--fy-800);--fy-mark:var(--fy-700);--fy-strong:var(--fy-950);
  --fy-line:var(--fy-950);--fy-soft:var(--fy-100);
  --fy-amber:#b06d0a;--fy-amber-bg:#fdf3e2;--fy-rose:#c23b3b;--fy-rose-bg:#fdeceb;
  --fy-shadow:0 1px 2px rgb(19 26 21/.04),0 8px 24px -12px rgb(19 26 21/.10);
  --fy-deep:color-mix(in srgb,var(--fy-950) 55%,#000);--fy-swirl:color-mix(in srgb,var(--fy-400) 22%,transparent);
  font-family:"Plus Jakarta Sans",ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;
  color:var(--foreground);background:var(--background);font-variant-numeric:tabular-nums;
}
.fy-root.fy-dark{
  --background:#0a0e0b;--muted:#111712;--card:#172019;--card-foreground:#e7eee9;--foreground:#e7eee9;
  --muted-foreground:#9ba69f;--border:#243029;--fy-faint:#8d9891;--fy-hatch:#5f6d65;
  --fy-text:var(--fy-400);--fy-mark:var(--fy-400);--fy-strong:color-mix(in oklab,var(--fy-400) 38%,#eef4f0);
  --fy-line:color-mix(in oklab,var(--fy-400) 60%,transparent);--fy-soft:color-mix(in oklab,var(--fy-a) 24%,#172019);
  --fy-amber:#f0b45a;--fy-amber-bg:rgb(240 180 90/.12);--fy-rose:#f39191;--fy-rose-bg:rgb(243 145 145/.12);
  --fy-shadow:0 1px 2px rgb(0 0 0/.3),0 14px 30px -16px rgb(0 0 0/.7);
}
.fy-primary{color:#f2f8f4;background:linear-gradient(180deg,var(--fy-700),var(--fy-950))}
.fy-primary:hover{background:linear-gradient(180deg,var(--fy-600),var(--fy-800))}
.fy-ghost{color:var(--foreground);background:var(--card);box-shadow:inset 0 0 0 1.5px var(--fy-line)}
.fy-ghost:hover{background:var(--fy-soft)}
.fy-hero{color:#f1f8f3;background:linear-gradient(135deg,var(--fy-800) 0%,var(--fy-950) 100%);box-shadow:0 14px 30px -16px color-mix(in srgb,var(--fy-950) 70%,transparent)}
.fy-swirl{position:relative;isolation:isolate;overflow:hidden;color:#eef6f1;background:var(--fy-deep)}
.fy-swirl::before{content:"";position:absolute;inset:-40%;z-index:-1;background:
  repeating-radial-gradient(circle at 78% 70%,transparent 0 14px,var(--fy-swirl) 15px 16px),
  radial-gradient(70% 60% at 85% 85%,var(--fy-700),transparent 70%),
  radial-gradient(60% 50% at 10% 0%,var(--fy-950),transparent 70%)}
.fy-hatch{background:repeating-linear-gradient(-45deg,var(--fy-hatch) 0 2.4px,transparent 2.4px 8px);box-shadow:inset 0 0 0 1.5px color-mix(in srgb,var(--fy-hatch) 35%,transparent)}
.fy-grid{display:grid;gap:14px;grid-template-columns:repeat(2,minmax(0,1fr));
  grid-template-areas:"s1 s2" "s3 s4" "an an" "re re" "pr pr" "tm tm" "pg pg" "tr tr"}
@media (min-width:768px){.fy-grid{gap:16px;grid-template-areas:"s1 s2" "s3 s4" "an an" "re pr" "tm tm" "pg tr"}}
@media (min-width:1280px){
  .fy-grid{grid-template-columns:repeat(12,minmax(0,1fr));grid-template-areas:
    "s1 s1 s1 s2 s2 s2 s3 s3 s3 s4 s4 s4"
    "an an an an an an re re re pr pr pr"
    "tm tm tm tm tm pg pg pg pg tr tr tr"}
}
`;

function riskPill(cat: string) {
  const u = (cat || "").toUpperCase();
  if (u.includes("HIGH")) return "text-[var(--fy-rose)] bg-[var(--fy-rose-bg)]";
  if (u.includes("MED")) return "text-[var(--fy-amber)] bg-[var(--fy-amber-bg)]";
  return "text-[var(--fy-text)] bg-[var(--fy-soft)]";
}

function RiskGauge({ stats }: { stats: Stats }) {
  const raw = useId();
  const pid = `pg-hatch-${raw.replace(/[^a-zA-Z0-9_-]/g, "")}`;
  const total = Math.max(stats.total_scans, 1);
  const highPct = (stats.high_risk / total) * 100;
  const medPct = (stats.medium_risk / total) * 100;
  const lowPct = (stats.low_risk / total) * 100;
  const threatPct = stats.total_scans ? Math.round(((stats.high_risk + stats.medium_risk) / stats.total_scans) * 100) : 0;
  const D = "M32 120a98 98 0 0 1 196 0";

  return (
    <div className="relative mx-auto mt-3 grid w-full max-w-[270px] flex-1 place-items-end">
      <svg viewBox="0 0 260 142" className="h-auto w-full overflow-visible" aria-hidden="true">
        <defs>
          <pattern id={pid} patternUnits="userSpaceOnUse" width="8" height="8">
            <rect width="8" height="8" style={{ fill: "var(--card)" }} />
            <path d="M-2 2l4-4M0 8l8-8M6 10l4-4" style={{ stroke: "var(--fy-hatch)", strokeWidth: 2 }} />
          </pattern>
        </defs>
        <path d={D} pathLength={100} fill="none" strokeWidth={40} strokeLinecap="round" style={{ stroke: "var(--muted)" }} />
        {stats.total_scans > 0 && (
          <>
            <path d={D} pathLength={100} fill="none" strokeWidth={40} strokeLinecap="round" style={{ stroke: "var(--fy-700)" }} strokeDasharray={`${lowPct} 100`} strokeDashoffset={0} />
            <path d={D} pathLength={100} fill="none" strokeWidth={40} strokeLinecap="round" style={{ stroke: "#e8a317" }} strokeDasharray={`${medPct} 100`} strokeDashoffset={-lowPct} />
            <path d={D} pathLength={100} fill="none" strokeWidth={40} strokeLinecap="round" style={{ stroke: "#c23b3b" }} strokeDasharray={`${highPct} 100`} strokeDashoffset={-(lowPct + medPct)} />
          </>
        )}
      </svg>
      <p className="absolute inset-x-0 bottom-0 grid justify-items-center">
        <span className="text-[40px] font-semibold leading-none tracking-[-0.05em]">{threatPct}%</span>
        <span className="mt-1 text-xs text-muted-foreground">Flagged Rate</span>
      </p>
    </div>
  );
}

export default function PhishGuardDashboard({
  onBackToLanding,
  theme: themeProp = "light",
  onThemeChange,
}: PhishGuardDashboardProps) {
  const [theme, setTheme] = useState<Theme>(themeProp);
  const [accent, setAccent] = useState("#b1491d");
  const [view, setView] = useState<View>("dashboard");
  const [query, setQuery] = useState("");
  const [trayOpen, setTrayOpen] = useState(false);

  // Real backend state
  const [stats, setStats] = useState<Stats>({ total_scans: 0, high_risk: 0, medium_risk: 0, low_risk: 0 });
  const [health, setHealth] = useState<Health | null>(null);
  const [history, setHistory] = useState<ScanItem[]>([]);
  const [modelInfo, setModelInfo] = useState<any>(null);
  const [brands, setBrands] = useState<any[]>([]);
  const [inspectScan, setInspectScan] = useState<any>(null);

  // Scanners state
  const [quickUrl, setQuickUrl] = useState("");
  const [urlInput, setUrlInput] = useState("http://paypal.com.account-verify.net/login");
  const [batchInput, setBatchInput] = useState("https://www.google.com\nhttp://sbi-kyc-update.xyz/login\nhttp://192.168.1.1/paypal/verify");
  const [urlMode, setUrlMode] = useState<"single" | "batch">("single");
  const [msgInput, setMsgInput] = useState("URGENT: Your SBI YONO account is suspended due to incomplete KYC. Update at http://sbi-kyc-update.xyz/login and confirm OTP.");
  const [msgMode, setMsgMode] = useState<"message" | "image">("message");
  const [imgFile, setImgFile] = useState<File | null>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<any>(null);
  const [batchResult, setBatchResult] = useState<any>(null);
  const [histType, setHistType] = useState("");
  const [histRisk, setHistRisk] = useState("");
  const [activeModel, setActiveModel] = useState<"random_forest" | "gradient_boosting" | "heuristics_only">("random_forest");
  const [switchingModel, setSwitchingModel] = useState(false);

  // Sidebar animated rail
  const [railRef, runRail] = useAnimate<HTMLSpanElement>();
  const navRefs = useRef<Partial<Record<View, HTMLButtonElement | null>>>({});

  useEffect(() => {
    setTheme(themeProp);
  }, [themeProp]);

  const toggleTheme = () => {
    const next = theme === "dark" ? "light" : "dark";
    setTheme(next);
    onThemeChange?.(next);
  };

  useLayoutEffect(() => {
    const el = navRefs.current[view];
    const rail = railRef.current;
    if (!el || !rail) return;
    const y = el.offsetTop + (el.offsetHeight - 40) / 2;
    runRail(rail, { y, opacity: 1 }, { duration: 0.45, ease: E_INOUT });
  }, [view, runRail, railRef]);

  const fetchAll = async (qStr = query, tStr = histType, rStr = histRisk) => {
    try {
      const params = new URLSearchParams({ limit: "50" });
      if (qStr.trim()) params.set("q", qStr.trim());
      if (tStr) params.set("type", tStr);
      if (rStr) params.set("risk", rStr);

      const [hRes, histRes] = await Promise.all([
        fetch("/api/health"),
        fetch(`/api/history?${params.toString()}`),
      ]);
      if (hRes.ok) {
        const hData = await hRes.json();
        setHealth(hData);
        if (hData.active_url_model) setActiveModel(hData.active_url_model);
      }
      if (histRes.ok) {
        const d = await histRes.json();
        if (d.stats) setStats(d.stats);
        setHistory(d.items || []);
      }
    } catch {
      /* ignore network hiccup */
    }
  };

  const fetchMeta = async () => {
    try {
      const [mRes, bRes] = await Promise.all([fetch("/api/model-info"), fetch("/api/brands")]);
      if (mRes.ok) setModelInfo(await mRes.json());
      if (bRes.ok) setBrands((await bRes.json()).brands || []);
    } catch {}
  };

  useEffect(() => {
    fetchAll();
    fetchMeta();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const t = setTimeout(() => fetchAll(query, histType, histRisk), 200);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query, histType, histRisk]);

  const parseApiJson = async (res: Response) => {
    const raw = await res.text();
    if (!raw) return null;
    try {
      return JSON.parse(raw);
    } catch {
      return null;
    }
  };

  const runUrl = async (targetUrl: string, jumpToUrlView = false) => {
    if (!targetUrl.trim()) return setError("Please enter a URL to scan.");
    setLoading(true);
    setError(null);
    setBatchResult(null);
    try {
      const r = await fetch("/api/analyze-url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: targetUrl.trim() }),
      });
      const d = await parseApiJson(r);
      if (!r.ok || !d?.valid) {
        setError(d?.error || d?.message || (r.ok ? "Invalid URL." : `Server error (HTTP ${r.status}). Please retry.`));
      } else {
        setScanResult(d);
        if (jumpToUrlView) {
          setUrlInput(targetUrl.trim());
          setUrlMode("single");
          setView("url");
        }
        fetchAll();
      }
    } catch {
      setError("Unable to reach /api/analyze-url");
    } finally {
      setLoading(false);
    }
  };

  const runBatch = async () => {
    const urls = batchInput.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (!urls.length) return setError("Enter at least one URL.");
    setLoading(true);
    setError(null);
    setScanResult(null);
    try {
      const r = await fetch("/api/analyze-batch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ urls }),
      });
      const d = await parseApiJson(r);
      if (!r.ok || !d?.valid) {
        setError(d?.error || (r.ok ? "Batch scan failed." : `Server error (HTTP ${r.status}). Please retry.`));
      } else {
        setBatchResult(d);
        fetchAll();
      }
    } catch {
      setError("Unable to reach /api/analyze-batch");
    } finally {
      setLoading(false);
    }
  };

  const runMessage = async () => {
    if (!msgInput.trim()) return setError("Please paste a message to analyze.");
    setLoading(true);
    setError(null);
    setBatchResult(null);
    try {
      const r = await fetch("/api/analyze-message", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: msgInput }),
      });
      const d = await parseApiJson(r);
      if (!r.ok || !d?.valid) {
        setError(d?.error || d?.message || (r.ok ? "Message scan failed." : `Server error (HTTP ${r.status}). Please retry.`));
      } else {
        setScanResult(d);
        fetchAll();
      }
    } catch {
      setError("Unable to reach /api/analyze-message");
    } finally {
      setLoading(false);
    }
  };

  const runImage = async () => {
    if (!imgFile) return setError("Please select a screenshot image first.");
    setLoading(true);
    setError(null);
    setBatchResult(null);
    try {
      const fd = new FormData();
      fd.append("image", imgFile);
      const r = await fetch("/api/analyze-image", { method: "POST", body: fd });
      const d = await parseApiJson(r);
      if (!r.ok || !d?.valid) {
        setError(
          d?.error ||
            d?.message ||
            (r.ok ? "OCR scan failed." : `OCR server error (HTTP ${r.status}). Please wait a moment and try again.`)
        );
      } else {
        setScanResult(d);
        fetchAll();
      }
    } catch {
      setError("Unable to reach /api/analyze-image");
    } finally {
      setLoading(false);
    }
  };

  const switchModel = async (modelKey: "random_forest" | "gradient_boosting" | "heuristics_only") => {
    setSwitchingModel(true);
    try {
      const r = await fetch("/api/model-select", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model: modelKey }),
      });
      if (r.ok) {
        setActiveModel(modelKey);
        fetchMeta();
      }
    } finally {
      setSwitchingModel(false);
    }
  };

  const openScanDetail = async (id: number) => {
    try {
      const r = await fetch(`/api/history/${id}`);
      if (r.ok) setInspectScan(await r.json());
    } catch {}
  };

  const deleteScan = async (id: number) => {
    await fetch(`/api/history/${id}`, { method: "DELETE" });
    fetchAll();
  };

  const clearAllHistory = async () => {
    await fetch("/api/history", { method: "DELETE" });
    fetchAll();
  };

  const dark = theme === "dark";
  const flaggedNotices = history.filter((h) => h.risk_category !== "LOW RISK").slice(0, 4);

  // Real Analytics Bars from SQLite stats
  const totalSafe = Math.max(stats.total_scans, 1);
  const bars = [
    { label: "URL", pct: Math.max(12, Math.round(((stats.by_type?.url || 0) / totalSafe) * 100)), val: stats.by_type?.url || 0, kind: "solid" },
    { label: "Msg", pct: Math.max(12, Math.round(((stats.by_type?.message || 0) / totalSafe) * 100)), val: stats.by_type?.message || 0, kind: "mid" },
    { label: "OCR", pct: Math.max(12, Math.round(((stats.by_type?.image || 0) / totalSafe) * 100)), val: stats.by_type?.image || 0, kind: "light" },
    { label: "High", pct: Math.max(12, Math.round((stats.high_risk / totalSafe) * 100)), val: stats.high_risk, kind: "dark" },
    { label: "Med", pct: Math.max(12, Math.round((stats.medium_risk / totalSafe) * 100)), val: stats.medium_risk, kind: "hatch" },
    { label: "Low", pct: Math.max(12, Math.round((stats.low_risk / totalSafe) * 100)), val: stats.low_risk, kind: "solid" },
    { label: "ML", pct: 95, val: "95%", kind: "dark" },
  ];

  const renderEvidenceBox = (res: any) => {
    if (!res) return null;
    return (
      <div className="mt-5 rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)] space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-border pb-4">
          <div className="flex items-center gap-4">
            <div className="grid h-16 w-16 place-items-center rounded-2xl bg-muted font-bold">
              <span className="text-2xl leading-none">{res.risk_score}</span>
              <span className="text-[10px] text-muted-foreground">/100</span>
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className={`rounded-full px-3 py-0.5 text-xs font-semibold ${riskPill(res.risk_category)}`}>{res.risk_category}</span>
                <span className="rounded-full bg-muted px-2.5 py-0.5 text-xs font-semibold uppercase text-muted-foreground">{res.scan_type}</span>
                {res.ml_score != null && (
                  <span className="rounded-full bg-[var(--fy-soft)] px-2.5 py-0.5 font-mono text-xs font-semibold text-[var(--fy-text)]">
                    ML: {res.ml_score}% ({res.ml_label})
                  </span>
                )}
              </div>
              <p className="mt-1.5 text-sm font-semibold break-all">{res.url || res.message_preview || res.filename}</p>
              <p className="mt-0.5 text-xs text-muted-foreground">{res.explanation}</p>
            </div>
          </div>
          <button type="button" onClick={() => setScanResult(null)} className="rounded-full p-1.5 text-muted-foreground hover:bg-muted">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div className="space-y-2">
            <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Detected Indicators ({(res.indicators || []).length})</p>
            {(res.indicators || []).length === 0 ? (
              <p className="rounded-xl bg-muted p-3 text-xs text-muted-foreground">No phishing indicators triggered.</p>
            ) : (
              (res.indicators || []).map((ind: any) => (
                <div key={ind.id} className="rounded-xl bg-muted p-3">
                  <div className="flex items-center justify-between text-xs font-semibold">
                    <span>{ind.name}</span>
                    <span className="text-[var(--fy-text)]">+{ind.weight}</span>
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">{ind.reason}</p>
                </div>
              ))
            )}
          </div>
          <div className="space-y-2">
            <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Recommendations</p>
            <ul className="list-disc space-y-1.5 pl-4 text-xs text-muted-foreground">
              {(res.recommendations || []).map((rec: string, i: number) => (
                <li key={i}>{rec}</li>
              ))}
            </ul>
            {res.extracted_text !== undefined && (
              <div className="mt-3">
                <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">OCR Extracted Text</p>
                <pre className="mt-1 max-h-32 overflow-auto whitespace-pre-wrap rounded-xl bg-muted p-2.5 font-mono text-xs">{res.extracted_text || "(No text detected)"}</pre>
              </div>
            )}
          </div>
        </div>
      </div>
    );
  };

  return (
    <MotionConfig reducedMotion="user">
      <div className={`fy-root ${dark ? "fy-dark" : ""} min-h-screen w-full`} style={{ "--fy-a": accent } as CSSProperties}>
        <style>{STYLE}</style>

        <div className="mx-auto flex min-h-[100dvh] w-full max-w-[100rem] gap-[14px] p-2.5 sm:p-[14px] lg:h-[100dvh] lg:overflow-hidden">
          {/* ── Sidebar (Fernly Architecture, Real PhishGuard Nav) ──────── */}
          <aside className="hidden h-full w-[240px] flex-none flex-col overflow-y-auto rounded-[26px] bg-muted pb-[18px] pt-[22px] lg:flex">
            <div className="flex items-center gap-3 px-[24px]">
              <div className="grid h-10 w-10 place-items-center rounded-xl bg-[var(--fy-700)] text-white">
                <ShieldCheck className="h-5 w-5" />
              </div>
              <div>
                <span className="block text-[19px] font-bold tracking-[-0.03em]">PhishGuard</span>
                <span className="block text-[11px] text-muted-foreground">Team 21 Console</span>
              </div>
            </div>

            <div className="relative mt-7">
              <span ref={railRef} aria-hidden="true" className="pointer-events-none absolute left-0 top-0 z-[1] h-10 w-[5px] rounded-r-md bg-[var(--fy-700)] opacity-0" />
              {NAV_GROUPS.map((g, gi) => (
                <nav key={g.id} className={gi ? "mt-5" : ""}>
                  <p className="px-7 pb-2 text-[11px] font-semibold uppercase tracking-[0.07em] text-[var(--fy-faint)]">{g.label}</p>
                  <ul>
                    {g.items.map((n) => {
                      const on = n.id === view;
                      const Icon = n.icon;
                      return (
                        <li key={n.id}>
                          <button
                            ref={(el) => { navRefs.current[n.id] = el; }}
                            type="button"
                            onClick={() => { setView(n.id); setError(null); }}
                            className={`relative flex w-full items-center gap-3 px-7 py-2.5 text-left text-[14.5px] transition-colors ${
                              on ? "font-semibold text-foreground" : "text-muted-foreground hover:text-foreground"
                            }`}
                          >
                            <Icon className={`h-5 w-5 flex-none ${on ? "text-[var(--fy-mark)]" : ""}`} strokeWidth={1.8} />
                            {n.label}
                            {n.id === "history" && (
                              <span className="ml-auto rounded-md bg-[var(--fy-950)] px-1.5 py-0.5 text-[10.5px] font-semibold text-[#f0f7f2]">
                                {stats.total_scans}
                              </span>
                            )}
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                </nav>
              ))}
            </div>

            <div className="fy-swirl mx-[16px] mt-auto rounded-[20px] px-4 pb-4 pt-[18px]">
              <span className="grid h-7 w-7 place-items-center rounded-full bg-[#eef6f1] text-[#071a10]">
                <Cpu className="h-4 w-4" />
              </span>
              <p className="mt-3 text-[17px] font-semibold leading-tight">ML + Heuristic Shield</p>
              <p className="mt-1 text-xs text-[#b9d4c3]">
                95% unseen URL acc · {health?.ocr_available ? "OCR Ready" : "OCR Offline"}
              </p>
              <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-white/20">
                <div className="h-full w-[95%] rounded-full bg-[#eef6f1]" />
              </div>
              <button
                type="button"
                onClick={() => setView("url")}
                className="mt-4 block w-full rounded-full bg-[var(--fy-800)] p-2.5 text-center text-xs font-semibold text-white hover:bg-[var(--fy-700)]"
              >
                Open URL Scanner
              </button>
            </div>
          </aside>

          {/* ── Main Area ──────────────────────────────────────────────── */}
          <div className="flex min-w-0 flex-1 flex-col gap-3 lg:min-h-0">
            <header className="relative z-30 flex items-center gap-3 rounded-[24px] bg-muted px-4 py-2.5">
              {onBackToLanding && (
                <button
                  type="button"
                  onClick={onBackToLanding}
                  className="inline-flex h-10 items-center gap-1.5 rounded-full bg-card px-3.5 text-xs font-semibold hover:bg-[var(--fy-soft)]"
                >
                  <ArrowLeft className="h-3.5 w-3.5" />
                  Landing
                </button>
              )}
              <div className="relative min-w-0 flex-1 sm:max-w-[380px]">
                <Search className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                <input
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search scan history (URL, brand, message)..."
                  className="h-10 w-full rounded-full bg-card pl-10 pr-4 text-sm outline-none focus:ring-2 focus:ring-[var(--fy-600)]"
                />
              </div>
              <div className="ml-auto flex items-center gap-2">
                <button
                  type="button"
                  onClick={toggleTheme}
                  aria-label="Toggle theme"
                  className="grid h-10 w-10 place-items-center rounded-full bg-card hover:bg-[var(--fy-soft)]"
                >
                  {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
                </button>
                <div className="relative">
                  <button
                    type="button"
                    onClick={() => setTrayOpen((o) => !o)}
                    aria-label="Recent Threat Alerts"
                    className="relative grid h-10 w-10 place-items-center rounded-full bg-card hover:bg-[var(--fy-soft)]"
                  >
                    <Bell className="h-4 w-4" />
                    {flaggedNotices.length > 0 && (
                      <span className="absolute right-2.5 top-2.5 h-2 w-2 rounded-full bg-[var(--fy-rose)]" />
                    )}
                  </button>
                  {trayOpen && (
                    <div className="absolute right-0 top-12 z-50 w-80 rounded-[20px] border border-border bg-card p-4 shadow-xl">
                      <p className="mb-2 text-sm font-semibold">Recent Flagged Threats</p>
                      {flaggedNotices.length === 0 ? (
                        <p className="text-xs text-muted-foreground">No medium/high risk scans yet.</p>
                      ) : (
                        <ul className="space-y-2">
                          {flaggedNotices.map((n) => (
                            <li key={n.id}>
                              <button
                                type="button"
                                onClick={() => { setTrayOpen(false); openScanDetail(n.id); }}
                                className="w-full rounded-xl bg-muted p-2.5 text-left text-xs hover:bg-[var(--fy-soft)]"
                              >
                                <div className="flex justify-between font-semibold">
                                  <span>{n.risk_category}</span>
                                  <span>{n.score}/100</span>
                                </div>
                                <p className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">{n.target_preview}</p>
                              </button>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}
                </div>
                <div className="hidden items-center gap-2.5 rounded-full bg-card py-1 pl-1.5 pr-3.5 sm:flex">
                  <span className="grid h-8 w-8 place-items-center rounded-full bg-[var(--fy-soft)] text-xs font-bold text-[var(--fy-text)]">T21</span>
                  <div className="leading-tight">
                    <span className="block text-xs font-semibold">Team 21</span>
                    <span className="block text-[10.5px] text-muted-foreground">SQLite WAL</span>
                  </div>
                </div>
              </div>
            </header>

            <main className="min-w-0 flex-1 overflow-y-auto rounded-[24px] bg-muted p-4 sm:p-6">
              {/* Mobile Nav Strip */}
              <div className="mb-4 flex gap-2 overflow-x-auto pb-1 lg:hidden">
                {NAV_GROUPS.flatMap((g) => g.items).map((n) => (
                  <button
                    key={n.id}
                    type="button"
                    onClick={() => setView(n.id)}
                    className={`flex-none rounded-full px-3.5 py-1.5 text-xs font-semibold ${
                      view === n.id ? "fy-primary" : "bg-card text-muted-foreground"
                    }`}
                  >
                    {n.label}
                  </button>
                ))}
              </div>

              {view === "dashboard" && (
                <div className="space-y-5">
                  <div className="flex flex-wrap items-end justify-between gap-4">
                    <div>
                      <h1 className="text-[28px] font-bold tracking-[-0.03em] sm:text-[34px]">Security Dashboard</h1>
                      <p className="text-sm text-muted-foreground">Live phishing telemetry, ML classifiers, and SQLite scan history.</p>
                    </div>
                    <div className="flex flex-wrap gap-2.5">
                      <button type="button" onClick={() => setView("url")} className="fy-primary inline-flex h-11 items-center gap-2 rounded-full px-5 text-sm font-semibold">
                        <Plus className="h-4 w-4" />
                        Scan URL
                      </button>
                      <button type="button" onClick={() => setView("message")} className="fy-ghost inline-flex h-11 items-center gap-2 rounded-full px-5 text-sm font-semibold">
                        <ScanSearch className="h-4 w-4" />
                        Message / OCR
                      </button>
                    </div>
                  </div>

                  <div className="fy-grid">
                    {/* 4 Real KPI Cards */}
                    <article style={{ gridArea: "s1" }} className="fy-hero flex min-h-[150px] flex-col rounded-[20px] p-5">
                      <div className="flex items-start justify-between">
                        <h2 className="text-[15px] font-medium">Total Scans</h2>
                        <button type="button" onClick={() => setView("history")} className="grid h-8 w-8 place-items-center rounded-full bg-[#f1f8f3] text-[var(--fy-950)]">
                          <ArrowUpRight className="h-4 w-4" />
                        </button>
                      </div>
                      <p className="mt-auto pt-3 text-[44px] font-semibold leading-none tracking-[-0.04em]">{stats.total_scans}</p>
                      <p className="mt-2 text-xs text-[#b9e6cb]">Avg Risk: {stats.average_score ?? "—"} / 100</p>
                    </article>

                    <article style={{ gridArea: "s2" }} className="flex min-h-[150px] flex-col rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)]">
                      <div className="flex items-start justify-between">
                        <h2 className="text-[15px] font-medium">High Risk</h2>
                        <button type="button" onClick={() => { setHistRisk("HIGH RISK"); setView("history"); }} className="grid h-8 w-8 place-items-center rounded-full border border-current">
                          <ArrowUpRight className="h-4 w-4" />
                        </button>
                      </div>
                      <p className="mt-auto pt-3 text-[44px] font-semibold leading-none tracking-[-0.04em] text-[var(--fy-rose)]">{stats.high_risk}</p>
                      <p className="mt-2 text-xs text-muted-foreground">Score ≥ 70 · Phishing</p>
                    </article>

                    <article style={{ gridArea: "s3" }} className="flex min-h-[150px] flex-col rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)]">
                      <div className="flex items-start justify-between">
                        <h2 className="text-[15px] font-medium">Medium Risk</h2>
                        <button type="button" onClick={() => { setHistRisk("MEDIUM RISK"); setView("history"); }} className="grid h-8 w-8 place-items-center rounded-full border border-current">
                          <ArrowUpRight className="h-4 w-4" />
                        </button>
                      </div>
                      <p className="mt-auto pt-3 text-[44px] font-semibold leading-none tracking-[-0.04em] text-[var(--fy-amber)]">{stats.medium_risk}</p>
                      <p className="mt-2 text-xs text-muted-foreground">Score 30–69 · Suspicious</p>
                    </article>

                    <article style={{ gridArea: "s4" }} className="flex min-h-[150px] flex-col rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)]">
                      <div className="flex items-start justify-between">
                        <h2 className="text-[15px] font-medium">Low Risk</h2>
                        <button type="button" onClick={() => { setHistRisk("LOW RISK"); setView("history"); }} className="grid h-8 w-8 place-items-center rounded-full border border-current">
                          <ArrowUpRight className="h-4 w-4" />
                        </button>
                      </div>
                      <p className="mt-auto pt-3 text-[44px] font-semibold leading-none tracking-[-0.04em] text-[var(--fy-text)]">{stats.low_risk}</p>
                      <p className="mt-2 text-xs text-muted-foreground">Score 0–29 · Safe</p>
                    </article>

                    {/* Threat Analytics Bar Chart */}
                    <section style={{ gridArea: "an" }} className="flex flex-col rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)]">
                      <h2 className="text-lg font-semibold">Scan &amp; Threat Breakdown</h2>
                      <ol className="mt-5 grid min-h-[175px] flex-1 grid-cols-7 gap-2.5">
                        {bars.map((b) => (
                          <li key={b.label} className="grid grid-rows-[1fr_auto] gap-2">
                            <div className="flex items-end">
                              <div
                                title={`${b.label}: ${b.val}`}
                                style={{ height: `${b.pct}%` }}
                                className={`w-full min-h-[28px] rounded-full ${
                                  b.kind === "hatch"
                                    ? "fy-hatch"
                                    : b.kind === "mid"
                                    ? "bg-[var(--fy-700)]"
                                    : b.kind === "light"
                                    ? "bg-[var(--fy-400)]"
                                    : b.kind === "dark"
                                    ? "bg-[var(--fy-strong)]"
                                    : "bg-[var(--fy-600)]"
                                }`}
                              />
                            </div>
                            <span className="text-center text-xs font-semibold text-muted-foreground">{b.label}</span>
                          </li>
                        ))}
                      </ol>
                    </section>

                    {/* Quick URL Scan Card (Replaces Reminders/Halcyon) */}
                    <section style={{ gridArea: "re" }} className="flex flex-col rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)]">
                      <h2 className="text-lg font-semibold">Quick URL Check</h2>
                      <p className="mt-1 text-xs text-muted-foreground">Test any suspicious link instantly using Random Forest + heuristics.</p>
                      <input
                        value={quickUrl}
                        onChange={(e) => setQuickUrl(e.target.value)}
                        placeholder="http://paypal-verify.xyz/login"
                        className="mt-4 h-11 w-full rounded-xl border border-border bg-muted px-3 font-mono text-xs outline-none focus:ring-2 focus:ring-[var(--fy-600)]"
                      />
                      <button
                        type="button"
                        onClick={() => runUrl(quickUrl || "http://paypal.com.account-verify.net/login", true)}
                        disabled={loading}
                        className="fy-primary mt-auto inline-flex h-11 w-full items-center justify-center gap-2 rounded-full text-sm font-semibold"
                      >
                        <ShieldAlert className="h-4 w-4" />
                        {loading ? "Scanning..." : "Run Threat Scan"}
                      </button>
                    </section>

                    {/* Active Engines Card (Replaces Projects) */}
                    <section style={{ gridArea: "pr" }} className="flex flex-col rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)]">
                      <div className="flex items-center justify-between">
                        <h2 className="text-lg font-semibold">Active Engines</h2>
                        <button type="button" onClick={() => setView("models")} className="rounded-full border border-border px-3 py-1 text-xs font-semibold hover:bg-muted">
                          Details
                        </button>
                      </div>
                      <ul className="mt-4 space-y-3 text-sm">
                        <li className="flex items-center justify-between">
                          <span className="flex items-center gap-2"><Cpu className="h-4 w-4 text-[var(--fy-mark)]" /> URL Random Forest</span>
                          <span className="rounded-full bg-[var(--fy-soft)] px-2.5 py-0.5 text-xs font-semibold text-[var(--fy-text)]">{health?.ml_available ? "95% Acc" : "Off"}</span>
                        </li>
                        <li className="flex items-center justify-between">
                          <span className="flex items-center gap-2"><MessageSquareWarning className="h-4 w-4 text-[var(--fy-mark)]" /> Message TF-IDF NLP</span>
                          <span className="rounded-full bg-[var(--fy-soft)] px-2.5 py-0.5 text-xs font-semibold text-[var(--fy-text)]">{health?.ml_available ? "100% Acc" : "Off"}</span>
                        </li>
                        <li className="flex items-center justify-between">
                          <span className="flex items-center gap-2"><Upload className="h-4 w-4 text-[var(--fy-mark)]" /> OpenCV + OCR</span>
                          <span className="rounded-full bg-[var(--fy-soft)] px-2.5 py-0.5 text-xs font-semibold text-[var(--fy-text)]">{health?.ocr_available ? "Ready" : "Missing"}</span>
                        </li>
                        <li className="flex items-center justify-between">
                          <span className="flex items-center gap-2"><Database className="h-4 w-4 text-[var(--fy-mark)]" /> SQLite WAL DB</span>
                          <span className="rounded-full bg-[var(--fy-soft)] px-2.5 py-0.5 text-xs font-semibold text-[var(--fy-text)]">{health?.database_ready ? "Connected" : "Error"}</span>
                        </li>
                      </ul>
                    </section>

                    {/* Recent Scans Card (Replaces Team Collaboration) */}
                    <section style={{ gridArea: "tm" }} className="rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)]">
                      <div className="flex items-center justify-between">
                        <h2 className="text-lg font-semibold">Recent Scans</h2>
                        <button type="button" onClick={() => setView("history")} className="rounded-full border border-border px-3 py-1 text-xs font-semibold hover:bg-muted">
                          All History
                        </button>
                      </div>
                      <ul className="mt-4 space-y-2.5">
                        {history.length === 0 ? (
                          <li className="text-xs text-muted-foreground">No scans recorded yet. Run a URL, Message, or Image scan!</li>
                        ) : (
                          history.slice(0, 4).map((item) => (
                            <li key={item.id}>
                              <button
                                type="button"
                                onClick={() => openScanDetail(item.id)}
                                className="flex w-full items-center gap-3 rounded-xl p-2 text-left hover:bg-muted"
                              >
                                <span className="grid h-9 w-9 flex-none place-items-center rounded-full bg-muted text-[11px] font-bold uppercase">
                                  {item.scan_type}
                                </span>
                                <span className="min-w-0 flex-1">
                                  <span className="block truncate font-mono text-xs font-semibold">{item.target_preview}</span>
                                  <span className="block text-[11px] text-muted-foreground">Score: {item.score}/100 {item.ml_score != null ? `· ML ${item.ml_score}%` : ""}</span>
                                </span>
                                <span className={`rounded-md px-2 py-0.5 text-[11px] font-semibold ${riskPill(item.risk_category)}`}>
                                  {item.risk_category}
                                </span>
                              </button>
                            </li>
                          ))
                        )}
                      </ul>
                    </section>

                    {/* Threat Distribution Gauge (Replaces Project Progress) */}
                    <section style={{ gridArea: "pg" }} className="flex flex-col rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)]">
                      <h2 className="text-lg font-semibold">Risk Distribution</h2>
                      <RiskGauge stats={stats} />
                      <ul className="mt-4 flex flex-wrap justify-center gap-4 text-xs text-muted-foreground">
                        <li className="flex items-center gap-1.5"><span className="h-3 w-3 rounded-full bg-[var(--fy-700)]" />Low ({stats.low_risk})</li>
                        <li className="flex items-center gap-1.5"><span className="h-3 w-3 rounded-full bg-[#e8a317]" />Medium ({stats.medium_risk})</li>
                        <li className="flex items-center gap-1.5"><span className="h-3 w-3 rounded-full bg-[#c23b3b]" />High ({stats.high_risk})</li>
                      </ul>
                    </section>

                    {/* ML Engine & Model Switcher Swirl Card */}
                    <section style={{ gridArea: "tr" }} className="fy-swirl flex min-h-[200px] flex-col rounded-[20px] p-5 shadow-[var(--fy-shadow)]">
                      <div className="flex items-center justify-between">
                        <h2 className="text-lg font-semibold">Active ML Model</h2>
                        <span className="rounded-full bg-white/15 px-2.5 py-0.5 text-[11px] font-semibold">
                          {switchingModel ? "Switching..." : activeModel === "heuristics_only" ? "Static" : "95.0% Acc"}
                        </span>
                      </div>

                      <div className="mt-3 grid grid-cols-3 gap-1 rounded-full bg-black/25 p-1">
                        {(
                          [
                            { id: "random_forest", label: "RF 200" },
                            { id: "gradient_boosting", label: "GB 120" },
                            { id: "heuristics_only", label: "Rules" },
                          ] as const
                        ).map((m) => {
                          const on = activeModel === m.id;
                          return (
                            <button
                              key={m.id}
                              type="button"
                              onClick={() => switchModel(m.id)}
                              className={`relative rounded-full py-1.5 text-[11px] font-bold transition-colors ${
                                on ? "text-[var(--fy-950)]" : "text-white/75 hover:text-white"
                              }`}
                            >
                              {on && (
                                <motion.span
                                  layoutId="active-model-pill"
                                  transition={{ type: "spring", bounce: 0.15, duration: 0.4 }}
                                  className="absolute inset-0 rounded-full bg-[#eef6f1]"
                                />
                              )}
                              <span className="relative z-10">{m.label}</span>
                            </button>
                          );
                        })}
                      </div>

                      <p className="mt-3 text-center text-xs text-[#b9d4c3]">
                        {activeModel === "random_forest"
                          ? "Random Forest (200 trees) + Heuristics"
                          : activeModel === "gradient_boosting"
                          ? "Gradient Boosting (120 trees) + Heuristics"
                          : "Rule-Based Heuristics Only"}
                      </p>

                      <div className="mt-auto flex justify-center gap-2.5 pt-3">
                        <button type="button" onClick={() => { setUrlMode("batch"); setView("url"); }} className="rounded-full bg-[#f1f8f3] px-4 py-2 text-xs font-bold text-[var(--fy-950)]">
                          Batch Scan
                        </button>
                        <button type="button" onClick={() => setView("models")} className="rounded-full bg-white/15 px-4 py-2 text-xs font-bold text-white hover:bg-white/25">
                          Model Info
                        </button>
                      </div>
                    </section>
                  </div>
                </div>
              )}

              {view === "url" && (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h1 className="text-2xl font-bold">URL &amp; Batch Phishing Scanner</h1>
                      <p className="text-sm text-muted-foreground">Static structural heuristics + 40-feature Random Forest ML + 20+ brand spoofing checks.</p>
                    </div>
                    <div className="flex gap-1 rounded-full bg-card p-1">
                      <button type="button" onClick={() => setUrlMode("single")} className={`rounded-full px-4 py-1.5 text-xs font-semibold ${urlMode === "single" ? "fy-primary" : "text-muted-foreground"}`}>Single URL</button>
                      <button type="button" onClick={() => setUrlMode("batch")} className={`rounded-full px-4 py-1.5 text-xs font-semibold ${urlMode === "batch" ? "fy-primary" : "text-muted-foreground"}`}>Batch (25 URLs)</button>
                    </div>
                  </div>

                  <div className="rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)] space-y-3">
                    {urlMode === "single" ? (
                      <>
                        <div className="flex flex-wrap gap-2.5">
                          <input value={urlInput} onChange={(e) => setUrlInput(e.target.value)} className="flex-1 rounded-xl border border-border bg-muted px-4 py-2.5 font-mono text-sm outline-none focus:ring-2 focus:ring-[var(--fy-600)]" />
                          <button type="button" onClick={() => runUrl(urlInput)} disabled={loading} className="fy-primary rounded-full px-6 py-2.5 text-sm font-semibold">
                            {loading ? "Scanning..." : "Analyze URL"}
                          </button>
                        </div>
                        <div className="flex flex-wrap gap-2 pt-1 text-xs">
                          <button type="button" onClick={() => setUrlInput("https://www.google.com")} className="rounded-full bg-muted px-3 py-1 hover:bg-[var(--fy-soft)]">Official Google</button>
                          <button type="button" onClick={() => setUrlInput("http://192.168.1.1/paypal/login")} className="rounded-full bg-muted px-3 py-1 hover:bg-[var(--fy-soft)]">IP + Brand</button>
                          <button type="button" onClick={() => setUrlInput("https://paypa1-secure.xyz/login")} className="rounded-full bg-muted px-3 py-1 hover:bg-[var(--fy-soft)]">Typosquatting</button>
                        </div>
                      </>
                    ) : (
                      <>
                        <textarea rows={5} value={batchInput} onChange={(e) => setBatchInput(e.target.value)} className="w-full rounded-xl border border-border bg-muted p-3 font-mono text-sm outline-none" />
                        <button type="button" onClick={runBatch} disabled={loading} className="fy-primary inline-flex items-center gap-2 rounded-full px-6 py-2.5 text-sm font-semibold">
                          <ListChecks className="h-4 w-4" />
                          {loading ? "Scanning Batch..." : "Scan All URLs"}
                        </button>
                      </>
                    )}
                    {error && <p className="rounded-xl bg-[var(--fy-rose-bg)] p-3 text-xs font-semibold text-[var(--fy-rose)]">{error}</p>}
                  </div>

                  {renderEvidenceBox(scanResult)}
                  {batchResult && (
                    <div className="rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)] space-y-2">
                      <p className="text-sm font-bold">Batch Results ({batchResult.count})</p>
                      {(batchResult.results || []).map((r: any, i: number) => (
                        <div key={i} className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-muted px-4 py-2.5 text-xs">
                          <span className="font-mono break-all">{r.url}</span>
                          <div className="flex items-center gap-2 font-semibold">
                            <span>{r.risk_score}/100</span>
                            {r.ml_score != null && <span>ML {r.ml_score}%</span>}
                            <span className={`rounded-full px-2.5 py-0.5 ${riskPill(r.risk_category)}`}>{r.risk_category}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {view === "message" && (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h1 className="text-2xl font-bold">Message NLP &amp; Screenshot OCR</h1>
                      <p className="text-sm text-muted-foreground">Analyzes SMS/WhatsApp/emails with TF-IDF ML + 9 rule categories, or extracts text from screenshots with RapidOCR.</p>
                    </div>
                    <div className="flex gap-1 rounded-full bg-card p-1">
                      <button type="button" onClick={() => { setError(null); setMsgMode("message"); }} className={`rounded-full px-4 py-1.5 text-xs font-semibold ${msgMode === "message" ? "fy-primary" : "text-muted-foreground"}`}>Message Text</button>
                      <button type="button" onClick={() => { setError(null); setMsgMode("image"); }} className={`rounded-full px-4 py-1.5 text-xs font-semibold ${msgMode === "image" ? "fy-primary" : "text-muted-foreground"}`}>Screenshot OCR</button>
                    </div>
                  </div>

                  <div className="rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)] space-y-3">
                    {msgMode === "message" ? (
                      <>
                        <textarea rows={5} value={msgInput} onChange={(e) => setMsgInput(e.target.value)} className="w-full rounded-xl border border-border bg-muted p-3 text-sm outline-none focus:ring-2 focus:ring-[var(--fy-600)]" />
                        <button type="button" onClick={runMessage} disabled={loading} className="fy-primary rounded-full px-6 py-2.5 text-sm font-semibold">
                          {loading ? "Analyzing..." : "Analyze Message"}
                        </button>
                      </>
                    ) : (
                      <>
                        <input type="file" accept=".png,.jpg,.jpeg,.webp,.bmp" onChange={(e) => { setError(null); setImgFile(e.target.files?.[0] ?? null); }} className="block w-full text-sm" />
                        <button type="button" onClick={runImage} disabled={loading} className="fy-primary inline-flex items-center gap-2 rounded-full px-6 py-2.5 text-sm font-semibold">
                          <Upload className="h-4 w-4" />
                          {loading ? "Extracting OCR..." : "Analyze Screenshot"}
                        </button>
                      </>
                    )}
                    {error && <p className="rounded-xl bg-[var(--fy-rose-bg)] p-3 text-xs font-semibold text-[var(--fy-rose)]">{error}</p>}
                  </div>
                  {renderEvidenceBox(scanResult)}
                </div>
              )}

              {view === "history" && (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h1 className="text-2xl font-bold">SQLite Scan History</h1>
                      <p className="text-sm text-muted-foreground">Searchable audit log stored locally in <code>instance/history.db</code>.</p>
                    </div>
                    <button type="button" onClick={clearAllHistory} className="inline-flex items-center gap-1.5 rounded-full bg-[var(--fy-rose-bg)] px-4 py-2 text-xs font-semibold text-[var(--fy-rose)]">
                      <Trash2 className="h-3.5 w-3.5" />
                      Clear History
                    </button>
                  </div>

                  <div className="flex flex-wrap gap-2.5">
                    <select value={histType} onChange={(e) => setHistType(e.target.value)} className="rounded-xl border border-border bg-card px-3 py-2 text-xs font-semibold">
                      <option value="">All Types</option>
                      <option value="url">URL</option>
                      <option value="message">Message</option>
                      <option value="image">Image / OCR</option>
                    </select>
                    <select value={histRisk} onChange={(e) => setHistRisk(e.target.value)} className="rounded-xl border border-border bg-card px-3 py-2 text-xs font-semibold">
                      <option value="">All Risks</option>
                      <option value="HIGH RISK">HIGH RISK</option>
                      <option value="MEDIUM RISK">MEDIUM RISK</option>
                      <option value="LOW RISK">LOW RISK</option>
                    </select>
                  </div>

                  <div className="overflow-x-auto rounded-[20px] bg-card p-4 shadow-[var(--fy-shadow)]">
                    <table className="w-full text-left text-xs">
                      <thead>
                        <tr className="border-b border-border text-muted-foreground">
                          <th className="p-2">ID</th>
                          <th className="p-2">Type</th>
                          <th className="p-2">Preview</th>
                          <th className="p-2">Score</th>
                          <th className="p-2">ML</th>
                          <th className="p-2">Category</th>
                          <th className="p-2">Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {history.map((item) => (
                          <tr key={item.id} className="border-b border-border/60 last:border-0">
                            <td className="p-2 font-mono">#{item.id}</td>
                            <td className="p-2 uppercase font-semibold">{item.scan_type}</td>
                            <td className="max-w-[260px] truncate p-2 font-mono">{item.target_preview}</td>
                            <td className="p-2 font-mono font-bold">{item.score}/100</td>
                            <td className="p-2 font-mono">{item.ml_score != null ? `${item.ml_score}%` : "—"}</td>
                            <td className="p-2"><span className={`rounded-full px-2.5 py-0.5 font-semibold ${riskPill(item.risk_category)}`}>{item.risk_category}</span></td>
                            <td className="flex gap-2 p-2">
                              <button type="button" onClick={() => openScanDetail(item.id)} className="rounded-full bg-muted px-3 py-1 font-semibold hover:bg-[var(--fy-soft)]">View</button>
                              <button type="button" onClick={() => deleteScan(item.id)} className="rounded-full bg-[var(--fy-rose-bg)] px-3 py-1 font-semibold text-[var(--fy-rose)]">Delete</button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    {history.length === 0 && <p className="py-8 text-center text-xs text-muted-foreground">No matching scan records.</p>}
                  </div>
                </div>
              )}

              {view === "models" && (
                <div className="space-y-5">
                  <h1 className="text-2xl font-bold">ML Models &amp; Protected Brands</h1>
                  <div className="grid gap-4 md:grid-cols-2">
                    <div className="rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)] space-y-2">
                      <div className="flex items-center justify-between">
                        <h2 className="font-bold">URL Phishing Classifier</h2>
                        <span className="rounded-full bg-[var(--fy-soft)] px-2.5 py-0.5 text-xs font-semibold text-[var(--fy-text)]">95.0% Unseen</span>
                      </div>
                      <p className="text-xs text-muted-foreground">{modelInfo?.url_model?.model_type || "RandomForestClassifier (CalibratedClassifierCV)"}</p>
                      <p className="text-xs text-muted-foreground">{modelInfo?.url_model?.n_estimators || 200} trees · {modelInfo?.url_model?.feature_count || 40} lexical/structural features</p>
                    </div>
                    <div className="rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)] space-y-2">
                      <div className="flex items-center justify-between">
                        <h2 className="font-bold">Message NLP Classifier</h2>
                        <span className="rounded-full bg-[var(--fy-soft)] px-2.5 py-0.5 text-xs font-semibold text-[var(--fy-text)]">100.0% Unseen</span>
                      </div>
                      <p className="text-xs text-muted-foreground">{modelInfo?.message_model?.model_type || "TF-IDF (1-2 ngrams) + LogisticRegression"}</p>
                      <p className="text-xs text-muted-foreground">{modelInfo?.message_model?.max_features || 3000} TF-IDF features · paired with 9 rule groups</p>
                    </div>
                  </div>
                  <div className="rounded-[20px] bg-card p-5 shadow-[var(--fy-shadow)]">
                    <h2 className="mb-3 font-bold">Protected Brands ({brands.length})</h2>
                    <div className="flex flex-wrap gap-2">
                      {brands.map((b) => (
                        <span key={b.key} className="inline-flex items-center gap-1.5 rounded-full bg-muted px-3 py-1 text-xs font-semibold">
                          <CheckCircle2 className="h-3.5 w-3.5 text-[var(--fy-mark)]" />
                          {b.display_name}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {view === "settings" && (
                <div className="max-w-xl space-y-5 rounded-[20px] bg-card p-6 shadow-[var(--fy-shadow)]">
                  <h1 className="text-2xl font-bold">Appearance Settings</h1>
                  <div>
                    <p className="mb-2 text-xs font-semibold uppercase text-muted-foreground">Theme</p>
                    <div className="flex gap-2.5">
                      <button type="button" onClick={() => { setTheme("light"); onThemeChange?.("light"); }} className={`rounded-full px-5 py-2 text-sm font-semibold ${!dark ? "fy-primary" : "bg-muted"}`}>Light</button>
                      <button type="button" onClick={() => { setTheme("dark"); onThemeChange?.("dark"); }} className={`rounded-full px-5 py-2 text-sm font-semibold ${dark ? "fy-primary" : "bg-muted"}`}>Dark</button>
                    </div>
                  </div>
                  <div>
                    <p className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase text-muted-foreground"><Palette className="h-3.5 w-3.5" /> Accent Color</p>
                    <div className="flex flex-wrap gap-2.5">
                      {ACCENTS.map((a) => (
                        <button
                          key={a.id}
                          type="button"
                          onClick={() => setAccent(a.hex)}
                          className={`inline-flex items-center gap-2 rounded-full px-4 py-2 text-xs font-semibold ${accent === a.hex ? "ring-2 ring-[var(--fy-600)] bg-[var(--fy-soft)]" : "bg-muted"}`}
                        >
                          <span className="h-4 w-4 rounded-full" style={{ background: a.hex }} />
                          {a.label}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </main>
          </div>
        </div>

        {/* Inspect Scan Modal */}
        <AnimatePresence>
          {inspectScan && (
            <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="fixed inset-0 z-[70] grid place-items-center bg-black/50 p-4 backdrop-blur-sm">
              <div className="max-h-[85vh] w-full max-w-2xl overflow-y-auto rounded-[22px] bg-card p-6 shadow-2xl">
                <div className="flex items-center justify-between border-b border-border pb-3">
                  <h2 className="text-lg font-bold">Scan #{inspectScan.scan_id} Details</h2>
                  <button type="button" onClick={() => setInspectScan(null)} className="rounded-full p-1.5 hover:bg-muted"><X className="h-4 w-4" /></button>
                </div>
                {renderEvidenceBox(inspectScan)}
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </MotionConfig>
  );
}
