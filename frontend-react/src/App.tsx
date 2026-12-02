import { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import PhishGuardDashboard from "@/components/PhishGuardDashboard";
import {
  IsometricCardStack,
  type IsometricCardItem,
} from "@/components/ui/isometric-card-stack";
import { ArrowRight, CornerDownLeft, Moon, ShieldCheck, Sun } from "lucide-react";

const PHISHGUARD_CARDS: IsometricCardItem[] = [
  {
    id: "url-heuristics",
    title: "URL Anatomy",
    subtitle: "Static IP, @-spoofing, Punycode & subdomain depth checks",
    category: "Layer 01",
    kind: "frosted",
  },
  {
    id: "brand-shield",
    title: "Brand Shield",
    subtitle: "20+ global & Indian banks with Levenshtein typosquatting",
    category: "Layer 02",
    kind: "paper",
  },
  {
    id: "ocr-inspector",
    title: "OpenCV + OCR",
    subtitle: "Screenshot preprocessing & RapidOCR text extraction",
    category: "Layer 03",
    kind: "window",
  },
  {
    id: "nlp-engine",
    title: "NLP + TF-IDF",
    subtitle: "9 social-engineering rules + LogisticRegression classifier",
    category: "Layer 04",
    kind: "mesh",
    captionLines: ["NLP Engine", "TF-IDF + Rules"],
  },
  {
    id: "launch-console",
    title: "Open Dashboard",
    subtitle: "Enter the PhishGuard investigation console",
    category: "Action",
    kind: "cta",
    ctaLabel: "Open Dashboard",
    ctaHref: "#dashboard",
    captionLines: ["Team 21 Console", "Live ML + SQLite"],
  },
  {
    id: "ml-accuracy",
    title: "95%",
    subtitle: "Random Forest (200 trees) accuracy on unseen URLs",
    category: "ML Model",
    kind: "metric",
    metricValue: 95,
  },
  {
    id: "phishguard-core",
    title: "PhishGuard",
    subtitle: "Zero-execution multimodal phishing defense",
    category: "Core",
    kind: "illustration",
  },
];

const EASE_3D: [number, number, number, number] = [0.16, 1, 0.3, 1];

export default function App() {
  const [page, setPage] = useState<"landing" | "dashboard">("landing");
  const [dark, setDark] = useState(false);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
  }, [dark]);

  // Press Enter on Landing page to trigger the 3D fly-through into Dashboard
  useEffect(() => {
    if (page !== "landing") return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Enter") {
        const tag = (e.target as HTMLElement | null)?.tagName;
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "BUTTON") return;
        e.preventDefault();
        setPage("dashboard");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [page]);

  return (
    <div
      className="relative min-h-screen w-full overflow-x-hidden bg-background"
      style={{ perspective: "1500px", perspectiveOrigin: "50% 45%" }}
    >
      <AnimatePresence mode="wait">
        {page === "dashboard" ? (
          <motion.div
            key="dashboard"
            initial={{
              opacity: 0,
              z: -480,
              rotateX: 16,
              rotateY: -6,
              scale: 0.84,
              filter: "blur(12px)",
            }}
            animate={{
              opacity: 1,
              z: 0,
              rotateX: 0,
              rotateY: 0,
              scale: 1,
              filter: "blur(0px)",
            }}
            exit={{
              opacity: 0,
              z: -320,
              rotateX: 10,
              scale: 0.9,
              filter: "blur(8px)",
            }}
            transition={{ duration: 0.78, ease: EASE_3D }}
            style={{ transformStyle: "preserve-3d", transformOrigin: "50% 50%" }}
            className="min-h-screen w-full will-change-transform"
          >
            <PhishGuardDashboard
              theme={dark ? "dark" : "light"}
              onThemeChange={(t) => setDark(t === "dark")}
              onBackToLanding={() => setPage("landing")}
            />
          </motion.div>
        ) : (
          <motion.div
            key="landing"
            initial={{
              opacity: 0,
              z: -240,
              rotateX: -8,
              scale: 0.92,
              filter: "blur(8px)",
            }}
            animate={{
              opacity: 1,
              z: 0,
              rotateX: 0,
              rotateY: 0,
              scale: 1,
              filter: "blur(0px)",
            }}
            exit={{
              opacity: 0,
              z: 380,
              rotateX: -14,
              rotateY: 7,
              scale: 1.22,
              filter: "blur(12px)",
            }}
            transition={{ duration: 0.65, ease: EASE_3D }}
            style={{ transformStyle: "preserve-3d", transformOrigin: "50% 50%" }}
            className="flex min-h-screen w-full flex-col items-center justify-center bg-background p-4 text-foreground will-change-transform sm:p-8"
          >
            <div className="w-full max-w-5xl space-y-5">
              <header className="flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-2.5">
                  <span className="grid h-9 w-9 place-items-center rounded-xl bg-emerald-700 text-white shadow-md shadow-emerald-900/20">
                    <ShieldCheck className="h-5 w-5" />
                  </span>
                  <div>
                    <p className="text-base font-bold tracking-tight">PhishGuard · Team 21</p>
                    <p className="text-xs text-muted-foreground">
                      Multimodal Phishing &amp; Brand Spoofing Detection
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2.5">
                  <button
                    type="button"
                    onClick={() => setDark((d) => !d)}
                    aria-label="Toggle theme"
                    className="grid h-9 w-9 place-items-center rounded-full border border-border bg-card hover:bg-muted"
                  >
                    {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
                  </button>
                  <button
                    type="button"
                    onClick={() => setPage("dashboard")}
                    className="inline-flex items-center gap-1.5 rounded-full bg-emerald-700 px-5 py-2 text-xs font-semibold text-white shadow-sm transition-transform hover:scale-[1.02] hover:bg-emerald-800 active:scale-95"
                  >
                    Open Dashboard
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </header>

              <IsometricCardStack
                cards={PHISHGUARD_CARDS}
                pillLabel="PhishGuard 7-Layer Defense"
                exploreLabel="Open Dashboard"
                exploreHref="#dashboard"
                metricValue={95}
                cardSpread={82}
                tiltIntensity={12}
                enableParallax={true}
                autoCycle={true}
                cycleIntervalMs={2400}
                showControls={true}
                onSignUpClick={() => setPage("dashboard")}
              />

              <div className="flex justify-center">
                <button
                  type="button"
                  onClick={() => setPage("dashboard")}
                  className="inline-flex items-center gap-2 rounded-full border border-border bg-card/80 px-4 py-1.5 text-xs text-muted-foreground shadow-sm backdrop-blur-sm transition-colors hover:text-foreground"
                >
                  <span>Press</span>
                  <kbd className="inline-flex items-center gap-1 rounded-md border border-border bg-muted px-1.5 py-0.5 font-mono text-[11px] font-semibold text-foreground">
                    Enter <CornerDownLeft className="h-3 w-3" />
                  </kbd>
                  <span>to fly into Dashboard</span>
                </button>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
