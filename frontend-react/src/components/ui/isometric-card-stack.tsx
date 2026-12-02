"use client";

import * as React from "react";
import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import {
  AnimatePresence,
  MotionConfig,
  motion,
  useMotionValue,
  useSpring,
  useTransform,
} from "framer-motion";
import {
  ArrowUpRight,
  ChevronLeft,
  ChevronRight,
  Pause,
  Play,
  RotateCcw,
} from "lucide-react";

/**
 * Merges Tailwind CSS class names while resolving utility conflicts.
 */
export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/**
 * Default referral URL used on interactive CTA and catalog links.
 */
export const TWENTY_FIRST_REFERRAL_URL = "https://21st.dev/?ref=mdruhulhasan";

/**
 * Supported visual layer presets for each card in the isometric stack.
 */
export type IsometricCardKind =
  | "frosted"
  | "paper"
  | "window"
  | "mesh"
  | "cta"
  | "metric"
  | "illustration";

/**
 * Data shape describing one layer card in the 3D stack.
 */
export interface IsometricCardItem {
  /** Unique layer identifier. */
  id: string;
  /** Primary visible title on the card and metadata pill. */
  title: string;
  /** Short sentence describing the surface material or role. */
  subtitle: string;
  /** Category tag shown inside the active metadata pill. */
  category: string;
  /** Visual surface preset rendered for this layer. */
  kind: IsometricCardKind;
  /** Percentage value displayed when kind is metric. */
  metricValue?: number;
  /** Action label displayed when kind is cta. */
  ctaLabel?: string;
  /** Destination link used by the cta pill button. */
  ctaHref?: string;
  /** Two short caption lines rendered in the bottom frosted footer strip. */
  captionLines?: [string, string];
}

/**
 * Configuration props for IsometricCardStack.
 */
export interface IsometricCardStackProps {
  /** Custom array of 7 layered cards to render along the diagonal axis. */
  cards?: IsometricCardItem[];
  /** Resting label displayed inside the centered bottom pill. */
  pillLabel?: string;
  /** Optional link URL attached to the resting bottom pill. */
  pillHref?: string;
  /** Label for the bottom-right catalog link. */
  exploreLabel?: string;
  /** Destination URL for the bottom-right catalog link. */
  exploreHref?: string;
  /** Overrides the displayed percentage on the metric card from 0 to 100. */
  metricValue?: number;
  /** Horizontal offset step in pixels between consecutive cards. */
  cardSpread?: number;
  /** Pointer parallax tilt strength in degrees. */
  tiltIntensity?: number;
  /** Enables pointer-driven 3D stage parallax tilt. */
  enableParallax?: boolean;
  /** Automatically cycles focus through the 7 card layers. */
  autoCycle?: boolean;
  /** Duration in milliseconds between auto-cycle steps. */
  cycleIntervalMs?: number;
  /** Toggles visibility of the compact layer navigation controls. */
  showControls?: boolean;
  /** Initial focused card index for uncontrolled usage. */
  defaultActiveIndex?: number | null;
  /** Controlled active card index. */
  activeIndex?: number | null;
  /** Callback fired when the active card index changes. */
  onActiveIndexChange?: (index: number | null) => void;
  /** Callback fired when the Sign up CTA button is clicked. */
  onSignUpClick?: (card: IsometricCardItem) => void;
  /** Optional class names merged onto the outer showcase container. */
  className?: string;
}

const DEFAULT_CARDS: IsometricCardItem[] = [
  {
    id: "marketing-scripts",
    title: "Marketing scripts",
    subtitle: "Frosted glass surface with soft light diffusion",
    category: "Surface",
    kind: "frosted",
  },
  {
    id: "paper",
    title: "Paper",
    subtitle: "Warm matte paper band over translucent glass",
    category: "Texture",
    kind: "paper",
  },
  {
    id: "windows",
    title: "Windows",
    subtitle: "Crisp translucent window frame with hairline edge",
    category: "Frame",
    kind: "window",
  },
  {
    id: "stage-blurs",
    title: "Stage blurs",
    subtitle: "Emerald radial mesh blur over frosted backing",
    category: "Atmosphere",
    kind: "mesh",
    captionLines: ["Stage blur", "Emerald mesh"],
  },
  {
    id: "sign-up",
    title: "Sign up",
    subtitle: "Frosted panel with raised interactive pill button",
    category: "Action",
    kind: "cta",
    ctaLabel: "Sign up",
    ctaHref: TWENTY_FIRST_REFERRAL_URL,
    captionLines: ["Tactile button", "Frosted surface"],
  },
  {
    id: "metric-progress",
    title: "48%",
    subtitle: "High-contrast metric panel with tabular progress bar",
    category: "Data",
    kind: "metric",
    metricValue: 48,
  },
  {
    id: "metaphors",
    title: "Metaphors",
    subtitle: "Botanical monolith illustration in warm daylight",
    category: "Artwork",
    kind: "illustration",
  },
];

function BotanicalMonolithArtwork({ title }: { title: string }) {
  return (
    <div className="relative h-full w-full overflow-hidden rounded-xl border border-black/10 bg-stone-200 shadow-xl shadow-black/10 dark:border-white/15 dark:bg-stone-900 dark:shadow-black/60">
      <svg
        viewBox="0 0 200 228"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="h-full w-full"
        aria-hidden="true"
      >
        <rect
          width="200"
          height="228"
          className="fill-stone-200 dark:fill-stone-800"
        />
        <polygon
          points="0,0 155,0 85,182 0,182"
          className="fill-stone-100/75 dark:fill-stone-700/35"
        />
        <polygon
          points="0,174 200,188 200,228 0,228"
          className="fill-stone-300/75 dark:fill-stone-950/90"
        />
        <polygon
          points="0,184 200,198 200,220 0,206"
          className="fill-stone-50 dark:fill-stone-800"
        />
        <polygon
          points="0,206 200,220 200,228 0,228"
          className="fill-stone-400/45 dark:fill-black/60"
        />
        <polygon
          points="24,195 134,202 114,214 6,206"
          className="fill-white/95 dark:fill-stone-700"
        />
        <polygon
          points="56,197 156,206 186,198 94,189"
          className="fill-stone-400/55 dark:fill-black/65"
        />
        <polygon
          points="154,62 184,70 184,198 154,206"
          className="fill-emerald-950"
        />
        <polygon
          points="56,52 92,48 184,70 154,62"
          className="fill-emerald-700 dark:fill-emerald-800"
        />
        <polygon
          points="56,52 154,62 154,206 56,195"
          className="fill-emerald-800 dark:fill-emerald-900"
        />
        <polygon
          points="56,52 154,62 154,96 56,88"
          className="fill-emerald-700/35 dark:fill-emerald-700/25"
        />
        <g className="stroke-emerald-500/25 dark:stroke-emerald-400/20" strokeWidth="1">
          <line x1="58" y1="70" x2="152" y2="79" />
          <line x1="58" y1="84" x2="152" y2="93" />
          <line x1="58" y1="99" x2="152" y2="108" />
          <line x1="58" y1="115" x2="152" y2="124" />
          <line x1="58" y1="132" x2="152" y2="140" />
          <line x1="58" y1="149" x2="152" y2="157" />
          <line x1="58" y1="166" x2="152" y2="174" />
          <line x1="58" y1="182" x2="152" y2="190" />
        </g>
        <g className="stroke-emerald-400/15" strokeWidth="1">
          <line x1="155" y1="79" x2="183" y2="86" />
          <line x1="155" y1="101" x2="183" y2="108" />
          <line x1="155" y1="124" x2="183" y2="130" />
          <line x1="155" y1="147" x2="183" y2="153" />
          <line x1="155" y1="170" x2="183" y2="176" />
        </g>
        <g>
          <path
            d="M119 57 C119 45 120 35 122 24"
            className="stroke-emerald-900 dark:stroke-emerald-400"
            strokeWidth="1.6"
            strokeLinecap="round"
          />
          <path
            d="M120 44 C111 40 105 35 102 29"
            className="stroke-emerald-900 dark:stroke-emerald-400"
            strokeWidth="1.3"
            strokeLinecap="round"
          />
          <path
            d="M120 39 C128 34 134 29 137 23"
            className="stroke-emerald-900 dark:stroke-emerald-400"
            strokeWidth="1.3"
            strokeLinecap="round"
          />
          <ellipse cx="100" cy="27" rx="5.8" ry="3.4" transform="rotate(-24 100 27)" className="fill-emerald-700 dark:fill-emerald-500" />
          <ellipse cx="111" cy="21" rx="5.2" ry="3.2" transform="rotate(-48 111 21)" className="fill-emerald-800 dark:fill-emerald-400" />
          <ellipse cx="124" cy="20" rx="5" ry="3.2" transform="rotate(14 124 20)" className="fill-emerald-600 dark:fill-emerald-400" />
          <ellipse cx="138" cy="22" rx="5.6" ry="3.3" transform="rotate(28 138 22)" className="fill-emerald-700 dark:fill-emerald-500" />
          <ellipse cx="130" cy="33" rx="4.4" ry="2.8" transform="rotate(20 130 33)" className="fill-emerald-800 dark:fill-emerald-600" />
          <ellipse cx="108" cy="37" rx="4.3" ry="2.7" transform="rotate(-18 108 37)" className="fill-emerald-600 dark:fill-emerald-500" />
        </g>
      </svg>
      <div aria-hidden="true" className="pointer-events-none absolute inset-0 rounded-xl ring-1 ring-inset ring-white/25 dark:ring-white/10" />
      <div className="pointer-events-none absolute inset-0 flex items-center justify-center pl-4 pt-3">
        <span className="text-[11px] font-medium tracking-tight text-white drop-shadow-sm">
          {title}
        </span>
      </div>
    </div>
  );
}

interface CardFaceProps {
  card: IsometricCardItem;
  metricOverride?: number;
  onSignUpClick?: (card: IsometricCardItem) => void;
}

function IsometricCardFace({
  card,
  metricOverride,
  onSignUpClick,
}: CardFaceProps) {
  const uid = React.useId().replace(/:/g, "");
  const paperFilterId = `paper-grain-${uid}`;

  switch (card.kind) {
    case "frosted":
      return (
        <div className="relative flex h-full w-full flex-col items-center justify-center overflow-hidden rounded-xl border border-black/10 bg-white/55 p-5 shadow-xl shadow-black/5 ring-1 ring-inset ring-white/70 backdrop-blur-md dark:border-white/15 dark:bg-zinc-900/50 dark:shadow-black/50 dark:ring-white/10">
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0 bg-gradient-to-br from-white/55 via-transparent to-stone-200/35 dark:from-white/10 dark:via-transparent dark:to-black/30"
          />
          <span className="relative z-10 text-center text-xs font-medium tracking-tight text-foreground/85">
            {card.title}
          </span>
        </div>
      );

    case "paper":
      return (
        <div className="relative flex h-full w-full flex-col overflow-hidden rounded-xl border border-black/10 bg-white/35 shadow-xl shadow-black/5 ring-1 ring-inset ring-white/50 backdrop-blur-sm dark:border-white/15 dark:bg-zinc-900/35 dark:shadow-black/50 dark:ring-white/10">
          <div className="relative flex h-[45%] w-full items-center justify-center border-b border-stone-300/70 bg-stone-200/95 pl-6 pr-3 dark:border-stone-700/70 dark:bg-stone-800/95">
            <svg
              aria-hidden="true"
              className="pointer-events-none absolute inset-0 h-full w-full opacity-25 dark:opacity-20"
            >
              <filter id={paperFilterId}>
                <feTurbulence
                  type="fractalNoise"
                  baseFrequency="0.85"
                  numOctaves="3"
                  stitchTiles="stitch"
                />
              </filter>
              <rect width="100%" height="100%" filter={`url(#${paperFilterId})`} />
            </svg>
            <span className="relative z-10 rounded-full border border-stone-400/50 bg-stone-100/80 px-4 py-1 text-[11px] font-medium tracking-tight text-stone-700 shadow-sm dark:border-stone-500/50 dark:bg-stone-900/70 dark:text-stone-200">
              {card.title}
            </span>
          </div>
          <div className="relative flex-1 bg-gradient-to-b from-white/25 to-stone-200/30 dark:from-white/5 dark:to-black/25" />
        </div>
      );

    case "window":
      return (
        <div className="relative flex h-full w-full flex-col overflow-hidden rounded-xl border border-black/10 bg-white/55 shadow-xl shadow-black/5 ring-1 ring-inset ring-white/70 backdrop-blur-md dark:border-white/15 dark:bg-zinc-900/50 dark:shadow-black/50 dark:ring-white/10">
          <div
            aria-hidden="true"
            className="flex h-7 items-center justify-end gap-1.5 border-b border-foreground/10 bg-white/35 px-3 dark:bg-white/5"
          >
            <span className="h-1.5 w-1.5 rounded-full bg-foreground/20" />
            <span className="h-1.5 w-1.5 rounded-full bg-foreground/20" />
            <span className="h-1.5 w-1.5 rounded-full bg-foreground/25" />
          </div>
          <div className="relative flex flex-1 items-center justify-center pl-6 pr-3">
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-3 top-3 bottom-3 rounded-lg border border-foreground/10"
            />
            <span className="relative z-10 text-xs font-medium tracking-tight text-foreground/85">
              {card.title}
            </span>
          </div>
        </div>
      );

    case "mesh":
      return (
        <div className="relative flex h-full w-full flex-col overflow-hidden rounded-xl border border-emerald-700/40 bg-emerald-900 shadow-xl shadow-emerald-950/20 ring-1 ring-inset ring-white/30 dark:border-emerald-400/25 dark:bg-emerald-950 dark:shadow-black/60">
          <div aria-hidden="true" className="pointer-events-none absolute -top-6 left-4 h-36 w-36 rounded-full bg-stone-100/50 blur-2xl dark:bg-emerald-200/20" />
          <div aria-hidden="true" className="pointer-events-none absolute top-10 -right-4 h-36 w-36 rounded-full bg-emerald-400/55 blur-2xl" />
          <div aria-hidden="true" className="pointer-events-none absolute bottom-4 left-2 h-32 w-32 rounded-full bg-teal-300/40 blur-2xl" />
          <div aria-hidden="true" className="pointer-events-none absolute -bottom-6 right-4 h-28 w-28 rounded-full bg-emerald-950/70 blur-xl" />
          <div aria-hidden="true" className="pointer-events-none absolute inset-0 bg-gradient-to-b from-white/15 via-transparent to-black/25" />
          <div className="relative z-10 flex flex-1 items-center justify-center pl-6 pr-3">
            <span className="text-[13px] font-medium tracking-tight text-white drop-shadow-sm">
              {card.title}
            </span>
          </div>
          <div className="relative z-10 flex items-center justify-between border-t border-white/20 bg-white/15 py-1.5 pl-6 pr-3 text-[9px] font-medium text-white/85 backdrop-blur-md dark:bg-black/25">
            <span>{card.captionLines?.[0] ?? "Stage blur"}</span>
            <span className="text-white/70">
              {card.captionLines?.[1] ?? "Emerald mesh"}
            </span>
          </div>
        </div>
      );

    case "cta": {
      const ctaText = card.ctaLabel ?? card.title;
      const href = card.ctaHref ?? TWENTY_FIRST_REFERRAL_URL;
      return (
        <div className="relative flex h-full w-full flex-col overflow-hidden rounded-xl border border-black/10 bg-white/75 shadow-xl shadow-black/5 ring-1 ring-inset ring-white/80 backdrop-blur-md dark:border-white/15 dark:bg-zinc-900/70 dark:shadow-black/55 dark:ring-white/15">
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0 bg-gradient-to-b from-white/55 via-transparent to-stone-200/35 dark:from-white/10 dark:via-transparent dark:to-black/35"
          />
          <div className="relative flex flex-1 items-center justify-center pl-8 pr-3 pt-2">
            <a
              href={href}
              target="_blank"
              rel="noopener noreferrer"
              onClick={(e) => {
                e.stopPropagation();
                if (onSignUpClick) {
                  e.preventDefault();
                  onSignUpClick(card);
                }
              }}
              className="relative z-20 inline-flex items-center justify-center rounded-full bg-gradient-to-b from-stone-400 to-stone-500 px-5 py-1.5 text-[11px] font-medium tracking-tight text-white shadow-md shadow-stone-900/20 ring-1 ring-inset ring-white/40 transition-[transform,filter] duration-150 hover:brightness-105 active:scale-95 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring dark:from-stone-600 dark:to-stone-700"
            >
              {ctaText}
            </a>
          </div>
          <div className="relative z-10 border-t border-foreground/10 bg-background/45 py-2 pl-4 pr-3.5 text-right text-[9px] leading-snug text-muted-foreground backdrop-blur-sm">
            <div className="font-medium text-foreground/80">
              {card.captionLines?.[0] ?? "Tactile button"}
            </div>
            <div>{card.captionLines?.[1] ?? "Frosted surface"}</div>
          </div>
        </div>
      );
    }

    case "metric": {
      const rawMetric = metricOverride ?? card.metricValue ?? 48;
      const clampedMetric = Math.max(0, Math.min(100, Math.round(rawMetric)));
      return (
        <div className="relative flex h-full w-full flex-col justify-between overflow-hidden rounded-xl border border-border bg-stone-100/95 py-4 pl-8 pr-4 shadow-xl shadow-black/10 ring-1 ring-inset ring-white/70 dark:bg-zinc-900/95 dark:shadow-black/60 dark:ring-white/10">
          <div className="pt-1">
            <span className="block text-[40px] font-medium leading-none tracking-tight text-stone-500 dark:text-stone-300 tabular-nums">
              {clampedMetric}%
            </span>
          </div>
          <div className="space-y-1.5">
            <div className="flex items-center justify-between pl-12 text-[9px] font-medium text-muted-foreground tabular-nums">
              <span>50</span>
              <span>100</span>
            </div>
            <div className="h-6 w-full overflow-hidden rounded-md border border-border/70 bg-stone-200/80 dark:bg-zinc-800">
              <div
                className="h-full bg-stone-400/80 transition-[width] duration-300 dark:bg-stone-500/80"
                style={{ width: `${clampedMetric}%` }}
              />
            </div>
          </div>
        </div>
      );
    }

    case "illustration":
      return <BotanicalMonolithArtwork title={card.title} />;
  }
}

/**
 * Interactive 3D perspective stack of 7 layered brand and UI surface cards.
 */
export function IsometricCardStack({
  cards = DEFAULT_CARDS,
  pillLabel = "Brand elements",
  pillHref,
  exploreLabel = "Explore on 21st.dev",
  exploreHref = TWENTY_FIRST_REFERRAL_URL,
  metricValue,
  cardSpread = 82,
  tiltIntensity = 12,
  enableParallax = true,
  autoCycle = false,
  cycleIntervalMs = 2800,
  showControls = true,
  defaultActiveIndex = null,
  activeIndex: controlledActiveIndex,
  onActiveIndexChange,
  onSignUpClick,
  className,
}: IsometricCardStackProps) {
  const [uncontrolledLockedIndex, setUncontrolledLockedIndex] = React.useState<
    number | null
  >(defaultActiveIndex);
  const [hoveredIndex, setHoveredIndex] = React.useState<number | null>(null);
  const [isCyclePlaying, setIsCyclePlaying] = React.useState(autoCycle);

  React.useEffect(() => {
    setIsCyclePlaying(autoCycle);
  }, [autoCycle]);

  const isControlled = controlledActiveIndex !== undefined;
  const lockedIndex = isControlled
    ? controlledActiveIndex
    : uncontrolledLockedIndex;

  const setLockedIndex = React.useCallback(
    (next: number | null) => {
      if (!isControlled) {
        setUncontrolledLockedIndex(next);
      }
      onActiveIndexChange?.(next);
    },
    [isControlled, onActiveIndexChange]
  );

  const activeIndex = hoveredIndex ?? lockedIndex;
  const cardCount = cards.length;

  React.useEffect(() => {
    if (!isCyclePlaying || cardCount === 0 || hoveredIndex !== null) return;
    const id = window.setInterval(() => {
      const current = lockedIndex;
      const next = current === null ? 0 : (current + 1) % cardCount;
      setLockedIndex(next);
    }, cycleIntervalMs);
    return () => window.clearInterval(id);
  }, [isCyclePlaying, cardCount, hoveredIndex, lockedIndex, cycleIntervalMs, setLockedIndex]);

  const pointerX = useMotionValue(0);
  const pointerY = useMotionValue(0);
  const smoothX = useSpring(pointerX, { stiffness: 150, damping: 24, mass: 0.7 });
  const smoothY = useSpring(pointerY, { stiffness: 150, damping: 24, mass: 0.7 });

  const clampedTilt = Math.max(0, Math.min(24, tiltIntensity));
  const stageRotateY = useTransform(
    smoothX,
    [-1, 1],
    [-clampedTilt * 0.45, clampedTilt * 0.45]
  );
  const stageRotateX = useTransform(
    smoothY,
    [-1, 1],
    [clampedTilt * 0.35, -clampedTilt * 0.35]
  );
  const glowOffsetX = useTransform(smoothX, [-1, 1], [-28, 28]);
  const glowOffsetY = useTransform(smoothY, [-1, 1], [-18, 18]);

  const handlePointerMove = React.useCallback(
    (e: React.PointerEvent<HTMLElement>) => {
      if (!enableParallax || clampedTilt === 0) return;
      const rect = e.currentTarget.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) return;
      const nx = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      const ny = ((e.clientY - rect.top) / rect.height) * 2 - 1;
      pointerX.set(Math.max(-1, Math.min(1, nx)));
      pointerY.set(Math.max(-1, Math.min(1, ny)));
    },
    [enableParallax, clampedTilt, pointerX, pointerY]
  );

  const handlePointerLeave = React.useCallback(() => {
    pointerX.set(0);
    pointerY.set(0);
  }, [pointerX, pointerY]);

  const stepCard = React.useCallback(
    (delta: number) => {
      if (cardCount === 0) return;
      setIsCyclePlaying(false);
      if (lockedIndex === null) {
        setLockedIndex(delta > 0 ? 0 : cardCount - 1);
      } else {
        setLockedIndex((lockedIndex + delta + cardCount) % cardCount);
      }
    },
    [cardCount, lockedIndex, setLockedIndex]
  );

  const handleKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLElement>) => {
      if (e.key === "ArrowRight" || e.key === "ArrowDown") {
        e.preventDefault();
        stepCard(1);
      } else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
        e.preventDefault();
        stepCard(-1);
      } else if (e.key === "Escape") {
        e.preventDefault();
        setIsCyclePlaying(false);
        setHoveredIndex(null);
        setLockedIndex(null);
      }
    },
    [stepCard, setLockedIndex]
  );

  const activeCard =
    activeIndex !== null && cards[activeIndex] ? cards[activeIndex] : null;
  const displayActiveTitle =
    activeCard?.kind === "metric" && metricValue !== undefined
      ? `${Math.max(0, Math.min(100, Math.round(metricValue)))}%`
      : activeCard?.title;

  const spreadX = Math.max(24, Math.min(112, cardSpread));
  const spreadY = Math.round(spreadX * 0.27);
  const centerIndex = (cardCount - 1) / 2;

  return (
    <MotionConfig reducedMotion="user">
      <section
        tabIndex={0}
        role="region"
        aria-label="Interactive brand elements card stack"
        onKeyDown={handleKeyDown}
        onPointerMove={handlePointerMove}
        onPointerLeave={handlePointerLeave}
        className={cn(
          "relative flex w-full flex-col justify-between overflow-hidden rounded-2xl border border-border bg-card text-card-foreground shadow-sm select-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          "min-h-[430px] sm:min-h-[520px] lg:min-h-[560px]",
          className
        )}
      >
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 bg-gradient-to-b from-muted/40 via-background to-muted/55 dark:from-muted/20 dark:via-card dark:to-background/95"
        />
        <motion.div
          aria-hidden="true"
          style={
            enableParallax ? { x: glowOffsetX, y: glowOffsetY } : undefined
          }
          className="pointer-events-none absolute left-1/2 top-1/2 h-80 w-3/4 max-w-xl -translate-x-1/2 -translate-y-1/2 rounded-full bg-card/90 blur-3xl dark:bg-white/[0.035]"
        />
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 rounded-2xl ring-1 ring-inset ring-foreground/5"
        />

        <div
          className="relative flex flex-1 items-center justify-center px-4 pt-8 pb-4"
          onMouseLeave={() => setHoveredIndex(null)}
        >
          <motion.div
            style={{
              transformPerspective: 1200,
              rotateX: enableParallax ? stageRotateX : 0,
              rotateY: enableParallax ? stageRotateY : 0,
              transformStyle: "preserve-3d",
            }}
            className="relative flex h-80 w-full max-w-3xl origin-center scale-[0.52] items-center justify-center sm:scale-[0.8] md:scale-[0.92] lg:scale-100"
          >
            {cards.map((card, index) => {
              const offsetFromCenter = index - centerIndex;
              const baseX = offsetFromCenter * spreadX;
              const baseY = -offsetFromCenter * spreadY;
              const baseZIndex = (cardCount - index) * 10;
              const isActive = activeIndex === index;
              const hasSelection = activeIndex !== null;

              let targetX = baseX;
              let targetY = baseY;
              let targetScale = 1;
              let targetRotateY = 46;
              let targetSkewY = 6;
              let targetOpacity = 1;
              let targetZIndex = baseZIndex;

              if (hasSelection) {
                if (isActive) {
                  targetX = baseX;
                  targetY = baseY - 22;
                  targetScale = 1.08;
                  targetRotateY = 16;
                  targetSkewY = 2;
                  targetOpacity = 1;
                  targetZIndex = 100;
                } else if (index < activeIndex) {
                  targetX = baseX - 24;
                  targetY = baseY + 10;
                  targetScale = 0.96;
                  targetOpacity = 0.52;
                } else {
                  targetX = baseX + 24;
                  targetY = baseY - 10;
                  targetScale = 0.97;
                  targetOpacity = 0.72;
                }
              }

              return (
                <div
                  key={card.id}
                  onMouseEnter={() => setHoveredIndex(index)}
                  style={{
                    zIndex: targetZIndex,
                    transform: `translate3d(${baseX}px, ${baseY}px, 0)`,
                  }}
                  className="absolute h-[224px] w-[184px]"
                >
                  <motion.div
                    initial={false}
                    animate={{
                      x: targetX - baseX,
                      y: targetY - baseY,
                      scale: targetScale,
                      rotateY: targetRotateY,
                      skewY: targetSkewY,
                      opacity: targetOpacity,
                    }}
                    transition={{
                      type: "spring",
                      stiffness: 260,
                      damping: 26,
                      mass: 0.85,
                    }}
                    style={{
                      transformPerspective: 1100,
                      transformStyle: "preserve-3d",
                    }}
                    className="relative h-full w-full"
                  >
                    <IsometricCardFace
                      card={card}
                      metricOverride={metricValue}
                      onSignUpClick={onSignUpClick}
                    />
                    <button
                      type="button"
                      aria-pressed={lockedIndex === index}
                      aria-label={`Inspect ${card.title} layer`}
                      onClick={() => {
                        setIsCyclePlaying(false);
                        setLockedIndex(lockedIndex === index ? null : index);
                      }}
                      className="absolute inset-0 z-10 cursor-pointer rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    />
                  </motion.div>
                </div>
              );
            })}
          </motion.div>
        </div>

        <footer className="relative z-20 flex flex-wrap items-center justify-between gap-3 px-5 pb-5 pt-1 sm:px-7">
          <div className="flex min-w-[140px] items-center gap-1.5">
            {showControls && (
              <>
                <button
                  type="button"
                  onClick={() => stepCard(-1)}
                  aria-label="Previous card layer"
                  className="inline-flex h-7 w-7 items-center justify-center rounded-full border border-border/70 bg-background/80 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <div
                  className="hidden items-center gap-1 rounded-full border border-border/70 bg-background/80 px-2 py-1.5 backdrop-blur-sm sm:flex"
                  role="tablist"
                  aria-label="Card layer selector"
                >
                  {cards.map((card, index) => {
                    const selected = activeIndex === index;
                    return (
                      <button
                        key={card.id}
                        type="button"
                        role="tab"
                        aria-selected={selected}
                        aria-label={`Select ${card.title}`}
                        onClick={() => {
                          setIsCyclePlaying(false);
                          setLockedIndex(lockedIndex === index ? null : index);
                        }}
                        className={cn(
                          "h-1.5 rounded-full transition-[width,background-color] duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                          selected
                            ? "w-4 bg-foreground"
                            : "w-1.5 bg-muted-foreground/40 hover:bg-muted-foreground/75"
                        )}
                      />
                    );
                  })}
                </div>
                <button
                  type="button"
                  onClick={() => stepCard(1)}
                  aria-label="Next card layer"
                  className="inline-flex h-7 w-7 items-center justify-center rounded-full border border-border/70 bg-background/80 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  aria-pressed={isCyclePlaying}
                  aria-label={isCyclePlaying ? "Pause auto-cycle" : "Start auto-cycle"}
                  onClick={() => setIsCyclePlaying((prev) => !prev)}
                  className="inline-flex h-7 w-7 items-center justify-center rounded-full border border-border/70 bg-background/80 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {isCyclePlaying ? (
                    <Pause className="h-3 w-3" aria-hidden="true" />
                  ) : (
                    <Play className="h-3 w-3" aria-hidden="true" />
                  )}
                </button>
                {lockedIndex !== null && (
                  <button
                    type="button"
                    aria-label="Reset card focus"
                    onClick={() => {
                      setIsCyclePlaying(false);
                      setHoveredIndex(null);
                      setLockedIndex(null);
                    }}
                    className="inline-flex h-7 w-7 items-center justify-center rounded-full border border-border/70 bg-background/80 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    <RotateCcw className="h-3 w-3" aria-hidden="true" />
                  </button>
                )}
              </>
            )}
          </div>

          <div className="flex justify-center">
            <AnimatePresence mode="wait" initial={false}>
              {activeCard ? (
                <motion.div
                  key={activeCard.id}
                  initial={{ opacity: 0, y: 4 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -4 }}
                  transition={{ duration: 0.16 }}
                  className="inline-flex items-center gap-2 rounded-full border border-border bg-background/90 px-3.5 py-1.5 text-xs shadow-sm backdrop-blur-md"
                >
                  <span className="rounded-full bg-muted px-2 py-0.5 text-[10px] font-medium text-muted-foreground">
                    {activeCard.category}
                  </span>
                  <span className="font-semibold text-foreground">
                    {displayActiveTitle}
                  </span>
                  <span className="hidden text-muted-foreground md:inline">
                    {activeCard.subtitle}
                  </span>
                  <span className="text-[11px] text-muted-foreground tabular-nums">
                    {(activeIndex ?? 0) + 1}/{cardCount}
                  </span>
                </motion.div>
              ) : pillHref ? (
                <motion.a
                  key="pill-link"
                  href={pillHref}
                  target="_blank"
                  rel="noopener noreferrer"
                  initial={{ opacity: 0, y: 4 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -4 }}
                  transition={{ duration: 0.16 }}
                  className="inline-flex items-center gap-1.5 rounded-full border border-border bg-background/90 px-4 py-1.5 text-xs font-medium text-muted-foreground shadow-sm backdrop-blur-md transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <span>{pillLabel}</span>
                </motion.a>
              ) : (
                <motion.button
                  key="pill-button"
                  type="button"
                  onClick={() => stepCard(1)}
                  initial={{ opacity: 0, y: 4 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -4 }}
                  transition={{ duration: 0.16 }}
                  className="inline-flex items-center rounded-full border border-border bg-background/90 px-4 py-1.5 text-xs font-medium text-muted-foreground shadow-sm backdrop-blur-md transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {pillLabel}
                </motion.button>
              )}
            </AnimatePresence>
          </div>

          <div className="flex min-w-[140px] justify-end">
            <a
              href={exploreHref}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-full px-2 py-1"
            >
              <span>{exploreLabel}</span>
              <ArrowUpRight className="h-3.5 w-3.5" aria-hidden="true" />
            </a>
          </div>
        </footer>
      </section>
    </MotionConfig>
  );
}

export default IsometricCardStack;
