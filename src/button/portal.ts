/**
 * Inline sign-in opens the provider’s page in a frame over the app.
 * The button ring expands around the frame. On slower devices the page
 * dims to keep the controls responsive. Closing restores focus to the app.
 *
 * What it relies on, and what happens without it:
 *
 *  - The frame loads the app's own sign-in route (`href`), which redirects to
 *    the provider as usual. The provider sees `Sec-Fetch-Dest: iframe`,
 *    renders its portal layout, and allows the framing only for an app whose
 *    registered redirect URIs include this page's origin. Where the provider
 *    refuses (not enabled for this app, an older provider) the frame never
 *    says "ready", and the page is navigated instead after a short wait.
 *  - Only a message from the provider's origin (`issuer`), from this frame,
 *    is obeyed, and a redirect it asks for must be an http(s) URL.
 *  - Motion: about a second to open, then nothing moves (WCAG 2.2.2);
 *    reduced motion gets a still hole that fades in and out, and no warp. Small screens and touch-first devices
 *    (where sign-in is the One app, not a framed page) navigate with the
 *    handoff instead.
 *
 * The overlay is attached to `<html>`, beside `<body>`, so the page can be
 * made inert (and warped) while the dialog is open without the dialog being
 * either. Only the warp applies an SVG displacement filter to the body. It is
 * removed, with every other change, when the portal closes. Everything is
 * styled from script (no stylesheet; CSP-friendly).
 */

import { beginHandoff, SIGN_IN_HANDOFF_GROUND } from "./handoff.js";

/** Message names used by the sign-in frame. */
export const PORTAL_MESSAGE = {
  ready: "one:portal:ready",
  redirect: "one:portal:redirect",
  close: "one:portal:close",
  resize: "one:portal:resize",
} as const;

/** Provider origin, document and timing for the portal. */
export type SignInPortalOptions = {
  /** The provider's origin. Messages from any other origin are ignored. Default `https://oauth.ultidem.com`. */
  issuer?: string;
  /** How long to wait for the provider to say it is showing, before navigating instead. Default 6000 ms. */
  readyTimeoutMs?: number;
  /** Default: the element's own document. */
  document?: Document;
};

/** Controls for an open sign-in portal. */
export type SignInPortal = {
  /** Pull the hole back into the button and give the page back. */
  close(): void;
};

const OVERLAY_ID = "one-signin-portal";
const LENS_ID = "one-signin-portal-lens";
const SVG_NS = "http://www.w3.org/2000/svg";
const DEFAULT_ISSUER = "https://oauth.ultidem.com";
const OPEN_MS = 1100;
const CLOSE_MS = 600;
const LEAVE_MS = 650;
const FRAME_WIDTH = 500;
/**
 * How wide the card may grow when it runs tall. A circle holds a squarer card
 * in a smaller hole, so a tall sign-in is laid out wider (its text reflows
 * shorter) before it is ever shrunk or scrolled.
 */
const MAX_FRAME_WIDTH = 680;
/** A wider card is only worth it for at least this many pixels. */
const WIDEN_STEP = 16;
/** Room between the card's corners and the horizon. */
const HORIZON_MARGIN = 44;
/** How tall the sign-in usually is (the first screen), for deciding at the click whether it fits. */
const EXPECTED_FRAME_HEIGHT = 500;
/** How far the card may be scaled down to fit before it scrolls instead. */
const MIN_FRAME_SCALE = 0.86;

/** The band of the One ring round the open hole: the logo's ring, scaled for a hole, still bold. */
const ringBand = (r: number): number => Math.max(14, Math.min(28, r * 0.055));
/** The hole a card of this size needs: its corners inside the horizon, with room. */
const radiusNeeded = (w: number, h: number): number => Math.hypot(w, h) / 2 + HORIZON_MARGIN;
/** The largest hole this window can show. */
const radiusAvailable = (win: Window): number => Math.min(win.innerWidth, win.innerHeight) / 2 - 16;

type Rgb = [number, number, number];
const WHITE: Rgb = [236, 230, 255];
// The ring as a glossy tube: lit from the top left, in shadow at the bottom right.
const LILAC: Rgb = [236, 178, 255];
const ORCHID: Rgb = [214, 64, 232];
const PURPLE: Rgb = [124, 58, 237];
const PLUM: Rgb = [58, 14, 92];
const rgba = (c: Rgb, a: number): string => `rgba(${c[0]},${c[1]},${c[2]},${Math.max(0, Math.min(1, a))})`;

const clamp01 = (t: number): number => Math.max(0, Math.min(1, t));
const easeInOut = (t: number): number => (t < 0.5 ? 4 * t * t * t : 1 - (-2 * t + 2) ** 3 / 2);
const easeOut = (t: number): number => 1 - (1 - t) ** 3;
const easeIn = (t: number): number => t * t * t;
/** Out, with a little overshoot: the hole opens a touch past its size and settles. */
const easeOutBack = (t: number): number => {
  const c = 1.25;
  return 1 + (c + 1) * (t - 1) ** 3 + c * (t - 1) ** 2;
};
const lerp = (a: number, b: number, t: number): number => a + (b - a) * t;

/** The ring follows a change of size on a spring: about 0.45 s, a slight overshoot. */
const RING_STIFFNESS = 150;
const RING_DAMPING = 2 * Math.sqrt(RING_STIFFNESS) * 0.62;

const prefersReducedMotion = (win: Window): boolean =>
  typeof win.matchMedia === "function" && win.matchMedia("(prefers-reduced-motion: reduce)").matches;

// Only Chromium reliably accelerates the full-page filter. The user agent
// stays here. Chrome on iOS uses WebKit and identifies itself as CriOS.
const isChromium = (win: Window): boolean => /Chrome\/|Chromium\//.test(win.navigator.userAgent);

let softwareSeen: boolean | null = null;
let warpTooSlow = false;

/**
 * Whether this browser draws without a GPU: no hardware WebGL (the context
 * refuses when it would be a slow software one), or a software renderer by
 * name. Without a GPU the portal simply dims the page. The check runs once
 * per page and the renderer's name stays here.
 */
export const drawsWithoutGpu = (win: Window): boolean => {
  if (softwareSeen !== null) return softwareSeen;
  let soft = true;
  try {
    const canvas = win.document.createElement("canvas");
    const gl = (canvas.getContext("webgl", { failIfMajorPerformanceCaveat: true }) ??
      canvas.getContext("experimental-webgl", { failIfMajorPerformanceCaveat: true })) as WebGLRenderingContext | null;
    if (gl && typeof gl.getParameter === "function") {
      const info = gl.getExtension("WEBGL_debug_renderer_info") as { UNMASKED_RENDERER_WEBGL: number } | null;
      const name = String(gl.getParameter(info ? info.UNMASKED_RENDERER_WEBGL : gl.RENDERER) ?? "");
      soft = /swiftshader|llvmpipe|softpipe|software|basic render/i.test(name);
      (gl.getExtension("WEBGL_lose_context") as { loseContext?: () => void } | null)?.loseContext?.();
    }
  } catch {
    soft = true;
  }
  softwareSeen = soft;
  return soft;
};

/** Reset the page's GPU and frame timing decisions (tests). */
export const forgetGpu = (): void => {
  softwareSeen = null;
  warpTooSlow = false;
};

/** Half the warped frames take longer than this: drop the warp and dim the page. */
const SLOW_FRAME_MS = 40;

/**
 * A screen where the portal makes sense: a fine pointer, and room for a hole
 * that holds the sign-in without crowding it. Anywhere else the button goes
 * to the sign-in page itself, with the handoff.
 */
export const portalSuits = (win: Window): boolean => {
  if (win.innerWidth < FRAME_WIDTH + 48) return false;
  if (radiusAvailable(win) < radiusNeeded(FRAME_WIDTH, EXPECTED_FRAME_HEIGHT)) return false;
  if (typeof win.matchMedia === "function" && win.matchMedia("(pointer: coarse)").matches) return false;
  return typeof win.document.body?.animate === "function";
};

function portalIcon(doc: Document, icon: "close" | "lock" | "check"): SVGSVGElement {
  const size = icon === "close" ? "14" : "22";
  const svg = doc.createElementNS(SVG_NS, "svg");
  svg.setAttribute("width", size);
  svg.setAttribute("height", size);
  svg.setAttribute("viewBox", icon === "close" ? "0 0 14 14" : "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  const add = (tag: string, attributes: Record<string, string>): void => {
    const node = doc.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
    svg.append(node);
  };
  const stroke = { stroke: "currentColor", "stroke-linecap": "round" };
  if (icon === "close") {
    add("path", { d: "M2 2l10 10M12 2L2 12", ...stroke, "stroke-width": "1.6" });
  } else if (icon === "lock") {
    add("rect", { x: "5", y: "10.5", width: "14", height: "10", rx: "2.6", fill: "currentColor" });
    add("path", { d: "M8.2 10.5V8.2a3.8 3.8 0 0 1 7.6 0v2.3", fill: "none", ...stroke, "stroke-width": "2" });
    add("circle", { cx: "12", cy: "15.4", r: "1.5", fill: "#3b0f63" });
  } else {
    add("path", { d: "M5.5 12.5l4.2 4.2L18.5 7.8", fill: "none", ...stroke, "stroke-width": "2.4", "stroke-linejoin": "round" });
  }
  return svg;
}

/**
 * The lens: a displacement map for a hole of radius `r` at the middle of a
 * `vw`×`vh` viewport. What is seen at a point comes from nearer the hole
 * (β = θ − θE²/θ, the point-lens equation), with a twist, fading with
 * distance so the far corners of the page barely move. Returns the map as an
 * image and the filter scale that decodes it, or null where there is no canvas.
 */
const LENS_MARGIN = 48;
const lensMap = (doc: Document, vw: number, vh: number, r: number): { url: string; scale: number } | null => {
  const step = 3; // one map pixel per 3 screen pixels; the filter interpolates
  // A margin round the screen, so the lens can drift towards the pointer.
  const mw = vw + LENS_MARGIN * 2;
  const mh = vh + LENS_MARGIN * 2;
  const w = Math.ceil(mw / step);
  const h = Math.ceil(mh / step);
  const c = doc.createElement("canvas");
  c.width = w;
  c.height = h;
  let g: CanvasRenderingContext2D | null = null;
  try {
    g = c.getContext("2d");
  } catch {
    g = null;
  }
  if (!g || typeof g.createImageData !== "function") return null;
  const einstein = r * 0.78;
  const offsets = new Float32Array(w * h * 2);
  let max = 1;
  for (let j = 0; j < h; j += 1) {
    for (let i = 0; i < w; i += 1) {
      const dx = i * step - mw / 2;
      const dy = j * step - mh / 2;
      const d = Math.hypot(dx, dy) || 1;
      const ux = dx / d;
      const uy = dy / d;
      const dd = Math.max(d, r * 0.92);
      const fall = Math.exp(-Math.max(0, d - r) / (r * 1.15));
      const pull = ((einstein * einstein) / dd) * fall;
      const twist = pull * 0.32;
      const ox = -ux * pull - uy * twist;
      const oy = -uy * pull + ux * twist;
      const k = (j * w + i) * 2;
      offsets[k] = ox;
      offsets[k + 1] = oy;
      max = Math.max(max, Math.abs(ox), Math.abs(oy));
    }
  }
  const scale = max * 2.04;
  const img = g.createImageData(w, h);
  for (let p = 0; p < w * h; p += 1) {
    img.data[p * 4] = Math.round((0.5 + (offsets[p * 2] ?? 0) / scale) * 255);
    img.data[p * 4 + 1] = Math.round((0.5 + (offsets[p * 2 + 1] ?? 0) / scale) * 255);
    img.data[p * 4 + 2] = 128;
    img.data[p * 4 + 3] = 255;
  }
  g.putImageData(img, 0, 0);
  return { url: c.toDataURL("image/png"), scale };
};

type Phase = "opening" | "open" | "closing" | "leaving";
type Scene = { x: number; y: number; r: number; fill: number; stroke: number; warp: number };

function createPortalSurface(win: Window, reduced: boolean, href: string, frameW: number) {
  const { document: doc, innerWidth: vw, innerHeight: vh } = win;
  const cx = vw / 2;
  // ── The overlay ──────────────────────────────────────────────────
  const overlay = doc.createElement("div");
  overlay.id = OVERLAY_ID;
  overlay.setAttribute("role", "dialog");
  overlay.setAttribute("aria-modal", "true");
  overlay.setAttribute("aria-label", "Sign in with One");
  Object.assign(overlay.style, { position: "fixed", inset: "0", zIndex: "2147483646" });

  // A backdrop blur can be recomputed on every opening frame. Without the
  // lens, fade a solid color over the page using only opacity.
  const dim = "rgba(8,5,20,0.68)";
  const scrim = doc.createElement("div");
  scrim.setAttribute("aria-hidden", "true");
  Object.assign(scrim.style, {
    position: "absolute",
    inset: "0",
    background: dim,
    opacity: "0",
    transition: `opacity ${reduced ? 200 : 700}ms ease-out`,
  });

  // The hole and its horizon, drawn.
  const canvas = doc.createElement("canvas");
  canvas.setAttribute("aria-hidden", "true");
  const dpr = Math.min(win.devicePixelRatio || 1, 2);
  canvas.width = Math.floor(vw * dpr);
  canvas.height = Math.floor(vh * dpr);
  Object.assign(canvas.style, { position: "absolute", inset: "0", width: "100%", height: "100%", pointerEvents: "none" });
  let ctx: CanvasRenderingContext2D | null = null;
  try {
    ctx = canvas.getContext("2d");
  } catch {
    ctx = null;
  }
  ctx?.scale(dpr, dpr);

  const frame = doc.createElement("iframe");
  frame.title = "Sign in with One";
  frame.src = href;
  frame.setAttribute("allow", "publickey-credentials-get; clipboard-write");
  // Not sandboxed: the provider page needs its own origin's script and
  // storage; it cannot reach this page (different origin), and this page
  // obeys only the provider's messages.
  Object.assign(frame.style, {
    position: "absolute",
    left: `${cx - frameW / 2}px`,
    width: `${frameW}px`,
    border: "0",
    background: "transparent",
    colorScheme: "normal",
    opacity: "0",
    visibility: "hidden",
    transition: "opacity 420ms ease-out, transform 420ms ease-out",
    transform: "translateY(8px) scale(0.985)",
  });

  const closeButton = doc.createElement("button");
  closeButton.type = "button";
  closeButton.setAttribute("aria-label", "Close sign-in");
  closeButton.append(portalIcon(doc, "close"));
  Object.assign(closeButton.style, {
    position: "absolute",
    width: "36px",
    height: "36px",
    display: "grid",
    placeItems: "center",
    padding: "0",
    borderRadius: "999px",
    border: "1px solid rgba(231,222,255,0.22)",
    background: "rgba(14,8,34,0.78)",
    color: "rgba(242,240,247,0.92)",
    cursor: "pointer",
    opacity: "0",
    transition: "opacity 240ms ease, background 160ms ease",
  });
  closeButton.addEventListener("mouseenter", () => (closeButton.style.background = "rgba(40,24,90,0.9)"));
  closeButton.addEventListener("mouseleave", () => (closeButton.style.background = "rgba(14,8,34,0.78)"));
  return { overlay, scrim, dim, canvas, ctx, dpr, frame, closeButton };
}

function createStatus(doc: Document, cy: number, reduced: boolean, raf: (fn: () => void) => number) {
  const status = doc.createElement("div");
  status.setAttribute("role", "status");
  const FONT = 'ui-sans-serif, system-ui, -apple-system, "Segoe UI", Inter, Roboto, "Helvetica Neue", Arial, sans-serif';
  Object.assign(status.style, {
    position: "absolute",
    left: "50%",
    top: `${cy}px`,
    width: "min(420px, 80vw)",
    margin: "0",
    textAlign: "center",
    color: "#f7f4ff",
    font: `400 16px/1.5 ${FONT}`,
    transform: "translate(-50%, -50%)",
    pointerEvents: "none",
  });
  const lock = portalIcon(doc, "lock");
  const check = portalIcon(doc, "check");
  const motionStep = (el: HTMLElement, delay: number, from: string): void => {
    Object.assign(el.style, {
      opacity: "0",
      transform: from,
      filter: "blur(6px)",
      transition: reduced
        ? "opacity 200ms linear"
        : `opacity 520ms ease ${delay}ms, transform 720ms cubic-bezier(0.22, 1, 0.36, 1) ${delay}ms, filter 520ms ease ${delay}ms`,
    });
    raf(() =>
      raf(() => {
        el.style.opacity = "1";
        el.style.transform = "none";
        el.style.filter = "none";
      }),
    );
  };
  /**
   * Say something in the hole: a seal (the ring, with a lock or a check), a
   * headline over two lines, the second in the ring's light, and a quieter
   * line under it. Each part arrives a beat after the last.
   */
  const say = (icon: "lock" | "check", first: string, second: string, detail?: string): void => {
    status.replaceChildren();
    const halo = doc.createElement("div");
    halo.setAttribute("aria-hidden", "true");
    Object.assign(halo.style, {
      position: "absolute",
      left: "50%",
      top: "50%",
      width: "460px",
      height: "460px",
      transform: "translate(-50%, -50%)",
      background: "radial-gradient(circle, rgba(124,58,237,0.22) 0%, rgba(124,58,237,0.08) 40%, rgba(124,58,237,0) 70%)",
      zIndex: "-1",
    });
    const seal = doc.createElement("div");
    seal.setAttribute("aria-hidden", "true");
    Object.assign(seal.style, {
      width: "58px",
      height: "58px",
      margin: "0 auto 22px",
      borderRadius: "999px",
      display: "grid",
      placeItems: "center",
      color: "#ffffff",
      background:
        "radial-gradient(circle at 35% 30%, #3a1680 0%, #1a0a44 70%) padding-box, linear-gradient(135deg, #ecb2ff, #d640e8 45%, #7c3aed 75%, #3a0e5c) border-box",
      border: "3px solid transparent",
      boxShadow: "0 0 28px rgba(214,64,232,0.45), 0 0 4px rgba(236,178,255,0.6)",
    });
    seal.append(icon === "lock" ? lock : check);
    const line = (text: string, accent: boolean): HTMLElement => {
      const el = doc.createElement("span");
      Object.assign(el.style, {
        display: "block",
        font: `700 34px/1.12 ${FONT}`,
        letterSpacing: "-0.025em",
        ...(accent
          ? {
              background: "linear-gradient(90deg, #f3d4ff, #e27cf3 55%, #b98bff)",
              webkitBackgroundClip: "text",
              backgroundClip: "text",
              color: "transparent",
            }
          : {}),
      });
      el.textContent = text;
      return el;
    };
    const headline = doc.createElement("p");
    headline.style.margin = "0";
    const l1 = line(first, false);
    const l2 = line(second, true);
    headline.append(l1, doc.createTextNode(" "), l2);
    status.append(halo, seal, headline);
    motionStep(seal, 0, "scale(0.7)");
    motionStep(l1, 110, "translateY(14px)");
    motionStep(l2, 200, "translateY(14px)");
    if (detail) {
      const d = doc.createElement("p");
      Object.assign(d.style, {
        margin: "16px auto 0",
        maxWidth: "300px",
        color: "rgba(231,222,255,0.74)",
        textWrap: "balance",
      });
      d.textContent = detail;
      status.append(d);
      motionStep(d, 340, "translateY(8px)");
    }
    status.style.transition = "none";
    status.style.transform = "translate(-50%, -50%)";
    status.style.opacity = "1";
    status.style.filter = "none";
  };
  const unsay = (): void => {
    status.style.transition = reduced ? "opacity 200ms linear" : "opacity 320ms ease, filter 320ms ease, transform 420ms ease";
    status.style.opacity = "0";
    if (!reduced) {
      status.style.filter = "blur(8px)";
      status.style.transform = "translate(-50%, calc(-50% - 12px))";
    }
  };
  return { status, say, unsay };
}

function createLens(
  win: Window & typeof globalThis, scrim: HTMLElement, dim: string, reduced: boolean,
  viewport: () => { vw: number; vh: number; targetR: number },
) {
  const doc = win.document;
  const body = doc.body;
  // The lens: an SVG filter the body wears while the hole is open.
  const lens = doc.createElementNS(SVG_NS, "svg");
  lens.setAttribute("aria-hidden", "true");
  lens.setAttribute("width", "0");
  lens.setAttribute("height", "0");
  Object.assign(lens.style, { position: "absolute", width: "0", height: "0" });
  const filter = doc.createElementNS(SVG_NS, "filter");
  filter.id = LENS_ID;
  filter.setAttribute("filterUnits", "userSpaceOnUse");
  filter.setAttribute("primitiveUnits", "userSpaceOnUse");
  filter.setAttribute("color-interpolation-filters", "sRGB");
  // Flat (no displacement) wherever the map does not reach: while the hole
  // changes size the map is stretched to the ring's size (see `drawLens`),
  // and a smaller map must leave the page around it straight.
  const flat = doc.createElementNS(SVG_NS, "feFlood");
  flat.setAttribute("flood-color", "rgb(128,128,128)");
  flat.setAttribute("result", "flat");
  const feImage = doc.createElementNS(SVG_NS, "feImage");
  feImage.setAttribute("preserveAspectRatio", "none");
  feImage.setAttribute("result", "map");
  const merge = doc.createElementNS(SVG_NS, "feMerge");
  merge.setAttribute("result", "lens");
  for (const input of ["flat", "map"]) {
    const node = doc.createElementNS(SVG_NS, "feMergeNode");
    node.setAttribute("in", input);
    merge.append(node);
  }
  const feDisplace = doc.createElementNS(SVG_NS, "feDisplacementMap");
  feDisplace.setAttribute("in", "SourceGraphic");
  feDisplace.setAttribute("in2", "lens");
  feDisplace.setAttribute("xChannelSelector", "R");
  feDisplace.setAttribute("yChannelSelector", "G");
  feDisplace.setAttribute("scale", "0");
  filter.append(flat, feImage, merge, feDisplace);
  lens.append(filter);
  let lensScale = 0;
  let lensShown = "";
  /** The radius the current map was drawn for; the ring may be on its way to it. */
  let lensR = viewport().targetR;
  /** How much the map is stretched to meet the ring: the ring's radius over the map's. */
  let lensStretch = 1;
  const bodyFilter = body.style.getPropertyValue("filter");
  const priority = body.style.getPropertyPriority("filter");
  const restoreFilter = (): void => body.style.setProperty("filter", bodyFilter, priority);
  /** Where the viewport is in the body's own coordinates (the filter's user space). */
  const lensOrigin = { x: 0, y: 0 };
  /** How far the lens has drifted towards the pointer, and where it is heading. */
  const lensShift = { x: 0, y: 0 };
  const shiftLens = (sx: number, sy: number): void => {
    const { vw, vh } = viewport();
    lensShift.x = sx;
    lensShift.y = sy;
    // Stretched about the middle of the screen, where the hole is.
    const k = lensStretch;
    feImage.setAttribute("x", String(lensOrigin.x + vw / 2 - (vw / 2 + LENS_MARGIN) * k + sx));
    feImage.setAttribute("y", String(lensOrigin.y + vh / 2 - (vh / 2 + LENS_MARGIN) * k + sy));
    feImage.setAttribute("width", String((vw + LENS_MARGIN * 2) * k));
    feImage.setAttribute("height", String((vh + LENS_MARGIN * 2) * k));
  };
  /** The newest map asked for: an older one finishing its decode later is dropped. */
  let lensToken = 0;
  /** Redraws once a new map is in (set once drawing is defined). */
  let afterLens: (() => void) | null = null;
  const placeLens = (): boolean => {
    const { vw, vh, targetR } = viewport();
    const map = lensMap(doc, vw, vh, targetR);
    if (!map) return false;
    const b = body.getBoundingClientRect();
    lensOrigin.x = -b.left;
    lensOrigin.y = -b.top;
    for (const el of [filter, flat, merge, feDisplace]) {
      el.setAttribute("x", String(lensOrigin.x));
      el.setAttribute("y", String(lensOrigin.y));
      el.setAttribute("width", String(vw));
      el.setAttribute("height", String(vh));
    }
    shiftLens(lensShift.x, lensShift.y);
    // A new map is decoded before it replaces the old one: an feImage whose
    // image is still loading shows nothing, and the page would flash
    // straight for a frame. Until then the old map keeps bending it,
    // stretched to the ring (see setWarp). The first map goes in at once:
    // nothing bends yet.
    const r = targetR;
    const swap = (): void => {
      if (lensToken !== token) return;
      lensR = r;
      feImage.setAttribute("href", map.url);
      lensScale = map.scale;
      lensShown = "";
      afterLens?.();
    };
    const token = ++lensToken;
    const preload = lensScale > 0 && typeof win.Image === "function" ? new win.Image() : null;
    if (preload && typeof preload.decode === "function") {
      preload.src = map.url;
      preload.decode().then(swap, swap);
    } else {
      swap();
    }
    return true;
  };
  let warp = !reduced && isChromium(win) && !warpTooSlow && !drawsWithoutGpu(win) && placeLens();
  if (warp) {
    scrim.style.setProperty("-webkit-backdrop-filter", "blur(1.5px) saturate(1.1)");
    Object.assign(scrim.style, {
      background: "radial-gradient(circle at 50% 50%, rgba(8,5,20,0.25) 0%, rgba(8,5,20,0.62) 75%)",
      backdropFilter: "blur(1.5px) saturate(1.1)",
    });
  }
  let warpApplied = false;
  /** On slow frames, remove both filters and keep the plain dim for this page visit. */
  const dropLens = (): void => {
    if (!warp) return;
    warp = false;
    warpApplied = false;
    warpTooSlow = true;
    lensToken += 1;
    restoreFilter();
    scrim.style.background = dim;
    scrim.style.backdropFilter = "";
    scrim.style.removeProperty("-webkit-backdrop-filter");
  };
  /** How strongly the site bends: 0 straight, 1 the full lens. */
  // The lens is drawn for the hole's settled size; while the ring grows or
  // shrinks towards it, the map stretches with the ring (the lens scales
  // with its radius: its reach and its pull both go as r), so the page
  // bends with the ring instead of jumping ahead of it.
  const setWarp = (strength: number, r: number, phase: Phase): void => {
    if (!warp) return;
    const k = phase === "open" && lensR > 0 ? Math.round((r / lensR) * 1000) / 1000 : 1;
    const s = Math.round(lensScale * k * clamp01(strength) * 10) / 10;
    const shown = `${s}:${k}`;
    if (shown === lensShown) return;
    lensShown = shown;
    if (k !== lensStretch) {
      lensStretch = k;
      shiftLens(lensShift.x, lensShift.y);
    }
    feDisplace.setAttribute("scale", String(s));
    warpApplied = s > 0;
    if (warpApplied) body.style.filter = `url(#${LENS_ID})`;
    else restoreFilter();
  };
  return {
    element: lens,
    setWarp,
    dropLens,
    get applied() { return warpApplied; },
    refresh() { if (warp) placeLens(); },
    onDecode(fn: () => void) { afterLens = fn; },
    dispose() {
      lensToken++;
      if (warp) restoreFilter();
      warp = false;
    },
  };
}

function createPainter(ctx: CanvasRenderingContext2D | null) {
  const dust = Array.from({ length: 160 }, () => ({
    a: Math.random() * Math.PI * 2,
    d: Math.sqrt(Math.random()) * 0.97,
    s: Math.random() < 0.85 ? 0.5 : 0.9,
    o: 0.15 + Math.random() * 0.5,
  }));

  return (scene: Scene, vw: number, vh: number): void => {
    if (!ctx) return;
    const { x, y, r, fill, stroke } = scene;
    ctx.clearRect(0, 0, vw, vh);
    if (r <= 0.5) return;

    // The hole: deep space, darkest at the heart, with still specks of dust.
    if (fill > 0) {
      const rf = Math.max(0, r - stroke * 0.5) * fill;
      const g = ctx.createRadialGradient(x, y, 0, x, y, rf);
      g.addColorStop(0, SIGN_IN_HANDOFF_GROUND);
      g.addColorStop(0.62, "#100732");
      g.addColorStop(0.9, "#1d0d4e");
      g.addColorStop(1, "#2a1470");
      ctx.fillStyle = g;
      ctx.beginPath();
      ctx.arc(x, y, rf, 0, Math.PI * 2);
      ctx.fill();
      for (const p of dust) {
        ctx.fillStyle = `rgba(231,222,255,${p.o * fill})`;
        ctx.beginPath();
        ctx.arc(x + Math.cos(p.a) * p.d * rf, y + Math.sin(p.a) * p.d * rf, p.s, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    // The One ring: the logo's ring as it flies, and the bold glossy band
    // round the hole once it is open, lit from the top left.
    const w = Math.max(1.5, stroke);
    const ringPath = (inset: number): void => {
      ctx.beginPath();
      ctx.arc(x, y, Math.max(0.5, r - inset), 0, Math.PI * 2);
    };
    const lit = (stops: [number, Rgb, number][]): CanvasGradient => {
      const g = ctx.createLinearGradient(x - r, y - r, x + r, y + r);
      for (const [at, c, a] of stops) g.addColorStop(at, rgba(c, a));
      return g;
    };
    // The body of the tube, with a soft glow of its own.
    ctx.shadowColor = rgba(ORCHID, 0.6);
    ctx.shadowBlur = 6;
    ctx.strokeStyle = lit([
      [0, LILAC, 1],
      [0.3, ORCHID, 1],
      [0.62, PURPLE, 1],
      [1, PLUM, 1],
    ]);
    ctx.lineWidth = w;
    ringPath(0);
    ctx.stroke();
    ctx.shadowBlur = 0;
    // Its round: shadow along the inner and outer edges.
    ctx.strokeStyle = rgba(PLUM, 0.35);
    ctx.lineWidth = w * 0.18;
    ringPath(w * 0.3);
    ctx.stroke();
    ringPath(-w * 0.41);
    ctx.stroke();
    // Its gloss: a highlight along the top of the tube, brightest where the light falls.
    ctx.strokeStyle = lit([
      [0, WHITE, 1],
      [0.3, WHITE, 0.75],
      [0.55, LILAC, 0.25],
      [0.8, ORCHID, 0],
    ]);
    ctx.lineWidth = Math.max(1.2, w * 0.14);
    ringPath(w * 0.14);
    ctx.stroke();
    // Reflected light along the outer edge, on the side away from the light.
    ctx.strokeStyle = lit([
      [0, LILAC, 0],
      [0.55, LILAC, 0],
      [1, LILAC, 0.5],
    ]);
    ctx.lineWidth = Math.max(1, w * 0.08);
    ringPath(-w * 0.36);
    ctx.stroke();
  };
}

function portalMessages(frame: HTMLIFrameElement, issuer: string, actions: {
  ready(): void;
  resize(height: number): void;
  close(): void;
  leave(to: string): void;
}) {
  return (event: MessageEvent): void => {
    if (event.source !== frame.contentWindow || event.origin !== issuer) return;
    const data = event.data as { type?: unknown; redirectTo?: unknown; height?: unknown } | null;
    if (!data || typeof data.type !== "string") return;
    if (data.type === PORTAL_MESSAGE.ready) {
      actions.ready();
    } else if (data.type === PORTAL_MESSAGE.resize && typeof data.height === "number" && Number.isFinite(data.height)) {
      actions.resize(data.height);
    } else if (data.type === PORTAL_MESSAGE.close) {
      actions.close();
    } else if (data.type === PORTAL_MESSAGE.redirect && typeof data.redirectTo === "string") {
      let url: URL;
      try {
        url = new URL(data.redirectTo);
      } catch {
        return;
      }
      if (url.protocol !== "https:" && url.protocol !== "http:") return;
      actions.leave(url.toString());
    }
  };
}

function createAnimation(
  from: Element, surface: ReturnType<typeof createPortalSurface>, lens: ReturnType<typeof createLens>,
  viewport: () => { vw: number; vh: number; cx: number; cy: number; targetR: number },
  phase: () => Phase, placeClose: (r: number) => void, reduced: boolean,
  now: () => number, raf: (fn: () => void) => number,
) {
  const { ctx, canvas } = surface;
  const mark = from.querySelector(".one-signin__mark") ?? from;
  const mr = mark.getBoundingClientRect();
  const r0 = (Math.max(mr.width, mr.height) || 18) / 2;
  const x0 = mr.left + mr.width / 2;
  const y0 = mr.top + mr.height / 2;
  const paint = createPainter(ctx);
  /** What is drawn: where the hole is, how big, how full, how thick its ring, how bent the site. */
  const scene = { x: x0, y: y0, r: r0, fill: 0, stroke: r0 * 0.42, warp: 0 };
  let lastTick = now();
  /** How fast the ring's radius is changing, in px/s, while it follows a new size. */
  let ringV = 0;
  const warpedFrames: number[] = [];
  const settled = (): boolean => Math.abs(scene.r - viewport().targetR) <= 0.3 && Math.abs(ringV) < 2;
  /** The open/close/leave timeline, as a function of time since it began; false once done. */
  let timeline: ((ms: number) => boolean) | null = null;
  let timelineStart = now();
  let rafId = 0;

  const draw = (): void => {
    lens.setWarp(scene.warp, scene.r, phase());
    const { vw, vh } = viewport();
    paint(scene, vw, vh);
  };
  lens.onDecode(() => {
    if (phase() === "open" || phase() === "opening") draw();
  });
  const tick = (): void => {
    const { targetR } = viewport();
    rafId = 0;
    const t = now();
    const raw = t - lastTick;
    const dt = Math.min(0.05, raw / 1000);
    lastTick = t;
    // This interval belongs to the previous draw, before the timeline advances.
    if (lens.applied && timeline === openTimeline) {
      warpedFrames.push(raw);
      // Skip the setup frame and take the median of at least five more.
      if (warpedFrames.length >= 6) {
        const sorted = warpedFrames.slice(1).sort((a, b) => a - b);
        if ((sorted[Math.floor(sorted.length / 2)] ?? 0) > SLOW_FRAME_MS) lens.dropLens();
      }
    }
    if (timeline && !timeline(t - timelineStart)) timeline = null;
    // Following a change of size.
    if (phase() === "open") scene.stroke = ringBand(scene.r);
    // On a spring, a little under-damped: it overshoots slightly and settles.
    if (phase() === "open" && !settled()) {
      for (let i = 0; i < 2; i += 1) {
        const h = dt / 2;
        ringV += (-RING_STIFFNESS * (scene.r - targetR) - RING_DAMPING * ringV) * h;
        scene.r += ringV * h;
      }
      if (settled()) {
        scene.r = targetR;
        ringV = 0;
      }
      placeClose(scene.r);
    }
    draw();
    // Nothing moves once it has opened and settled: no frames are asked for.
    if (timeline || (phase() === "open" && !settled())) rafId = raf(tick);
  };
  const wake = (): void => {
    if (reduced) {
      draw();
      return;
    }
    if (!rafId) {
      lastTick = now();
      rafId = raf(tick);
    }
  };

  // Open: the ring pops out of the button, swings to the middle on a curve,
  // and opens; the site bends as it does.
  const POP = 0.12;
  const FLY = 0.46;
  // The curve's bend: away from the middle of the screen, so it swings.
  const { cx, cy } = viewport();
  const bend = { x: lerp(x0, cx, 0.5) + (y0 - cy) * 0.35, y: lerp(y0, cy, 0.5) - (x0 - cx) * 0.35 - 60 };
  const openTimeline = (ms: number): boolean => {
    const { cx, cy, targetR } = viewport();
    const p = clamp01(ms / OPEN_MS);
    const midR = Math.min(targetR * 0.3, 70);
    if (p < POP) {
      const q = p / POP;
      scene.x = x0;
      scene.y = y0;
      scene.r = r0 * (1 + 0.8 * easeOutBack(q));
    } else if (p < FLY) {
      const q = easeInOut((p - POP) / (FLY - POP));
      const u = 1 - q;
      scene.x = u * u * x0 + 2 * u * q * bend.x + q * q * cx;
      scene.y = u * u * y0 + 2 * u * q * bend.y + q * q * cy;
      scene.r = lerp(r0 * 1.8, midR, q);
    } else {
      const q = clamp01((p - FLY) / (1 - FLY));
      scene.x = cx;
      scene.y = cy;
      scene.r = lerp(midR, targetR, easeOutBack(q));
    }
    // The logo's stroke is about a fifth of its width; as it opens it thins
    // to the hole's band, never to a hairline.
    scene.stroke = p < FLY ? scene.r * 0.42 : lerp(midR * 0.42, ringBand(scene.r), easeOut(clamp01((p - FLY) / 0.35)));
    // The dark keeps up with the ring as it opens: no gap for the page to show through.
    scene.fill = p < FLY ? 0 : 1;
    scene.warp = easeInOut(clamp01((p - FLY) / (1 - FLY)));
    return p < 1;
  };
  const start = (): void => {
    if (reduced) {
      const { targetR } = viewport();
      Object.assign(scene, { x: cx, y: cy, r: targetR, fill: 1, stroke: ringBand(targetR), warp: 0 });
      canvas.style.transition = "opacity 200ms linear";
      canvas.style.opacity = "0";
      draw();
      raf(() => (canvas.style.opacity = "1"));
    } else {
      timeline = openTimeline;
      timelineStart = now();
      wake();
    }
    // The button gives a little as its ring leaves it.
    if (typeof from.animate === "function" && !reduced) {
      from.animate([{ scale: "1" }, { scale: "0.97" }, { scale: "1" }], { duration: 380, easing: "ease-out" });
    }
  };

  const close = (): void => {
    const { cx, cy } = viewport();
    // Back the way it came: the hole closes to a ring and returns to the
    // button, and the site straightens.
    const start = { ...scene };
    timeline = (ms) => {
      const p = clamp01(ms / CLOSE_MS);
      const shrink = easeIn(clamp01(p / 0.6));
      const travel = easeInOut(clamp01((p - 0.35) / 0.65));
      scene.r = lerp(start.r, r0, Math.min(1, shrink * 0.92 + travel * 0.08));
      scene.fill = lerp(start.fill, 0, easeIn(clamp01(p / 0.5)));
      scene.warp = lerp(start.warp, 0, easeOut(clamp01(p / 0.55)));
      scene.stroke = lerp(start.stroke, r0 * 0.42, travel);
      scene.x = lerp(cx, x0, travel);
      scene.y = lerp(cy, y0, travel);
      canvas.style.opacity = String(1 - easeIn(clamp01((p - 0.75) / 0.25)));
      return p < 1;
    };
    timelineStart = now();
    wake();
  };
  const leave = (): void => {
    const { vw, vh } = viewport();
    // The hole swallows the screen while the browser loads the app.
    const start = { ...scene };
    const full = Math.hypot(vw, vh) / 2 + 40;
    timeline = (ms) => {
      const p = easeIn(clamp01(ms / LEAVE_MS));
      scene.r = lerp(start.r, full, p);
      scene.warp = lerp(start.warp, 1.6, p);
      return ms < LEAVE_MS + 200;
    };
    timelineStart = now();
    wake();
  };
  return {
    scene, draw, wake, start, close, leave,
    stop() {
      if (rafId) canvas.ownerDocument.defaultView?.cancelAnimationFrame?.(rafId);
      timeline = null;
    },
  };
}

/**
 * Open the portal from `from` (the button) to `href` (the app's sign-in
 * route). Returns null, having changed nothing, when the portal does not
 * suit this screen or one is already open: navigate as usual then.
 */
export function openSignInPortal(from: Element, href: string, options: SignInPortalOptions = {}): SignInPortal | null {
  const doc = options.document ?? from.ownerDocument;
  const view = doc.defaultView;
  const html = doc.documentElement;
  const body = doc.body;
  if (!view || !body || doc.getElementById(OVERLAY_ID) || !portalSuits(view)) return null;
  const win = view;

  const address = options.issuer ?? DEFAULT_ISSUER;
  let end = address.length;
  while (end && address[end - 1] === "/") end--;
  const issuer = address.slice(0, end);
  const reduced = prefersReducedMotion(win);
  const readyTimeoutMs = options.readyTimeoutMs ?? 6000;
  const now = (): number => (typeof performance !== "undefined" ? performance.now() : Date.now());
  const raf = (fn: () => void): number => (typeof win.requestAnimationFrame === "function" ? win.requestAnimationFrame(fn) : (fn(), 0));

  // ── Geometry ──────────────────────────────────────────────────────
  let vw = win.innerWidth;
  let vh = win.innerHeight;
  let cx = vw / 2;
  let cy = vh / 2;
  let frameW = Math.min(FRAME_WIDTH, vw - 48);
  let maxR = radiusAvailable(win);
  /** How tall the sign-in says it is. */
  let contentH = EXPECTED_FRAME_HEIGHT;
  /**
   * Fitting the sign-in in the hole: a hole big enough for it, with room;
   * where the window will not allow that, the card a little smaller; and
   * past that, a frame that scrolls.
   */
  const fit = (h: number): { r: number; scale: number; height: number } => {
    const need = radiusNeeded(frameW, h);
    if (need <= maxR) return { r: Math.max(240, need), scale: 1, height: h };
    const scale = (2 * (maxR - HORIZON_MARGIN)) / Math.hypot(frameW, h);
    if (scale >= MIN_FRAME_SCALE) return { r: maxR, scale, height: h };
    const inside = (2 * (maxR - HORIZON_MARGIN)) / MIN_FRAME_SCALE;
    return { r: maxR, scale: MIN_FRAME_SCALE, height: Math.sqrt(Math.max(0, inside * inside - frameW * frameW)) };
  };
  /**
   * The width that fits a card of this content best: one about as wide as it
   * is tall (the text area kept, reflowed), within the window and the hole.
   * Only ever wider than now, so a card never flips back and forth.
   */
  const widerFor = (h: number): number | null => {
    if (radiusNeeded(frameW, h) <= maxR) return null;
    const ceiling = Math.min(MAX_FRAME_WIDTH, vw - 48, 2 * (maxR - HORIZON_MARGIN) - 80);
    const square = Math.round(Math.sqrt(frameW * h));
    const next = Math.min(ceiling, square);
    return next - frameW >= WIDEN_STEP ? next : null;
  };
  let fitted = fit(contentH);
  let frameH = fitted.height;
  let targetR = fitted.r;

  let surface, statusView;
  let lens: ReturnType<typeof createLens>;
  try {
    surface = createPortalSurface(win, reduced, href, frameW);
    lens = createLens(win, surface.scrim, surface.dim, reduced, () => ({ vw, vh, targetR }));
    statusView = createStatus(doc, cy, reduced, raf);
  } catch {
    // All nodes are still detached. Leave navigation to the link.
    return null;
  }
  const { overlay, scrim, canvas, ctx, dpr, frame, closeButton } = surface;
  const { status, say, unsay } = statusView;
  /** The promise stays up at least this long before the sign-in replaces it. */
  const PROMISE_MS = 1700;
  let promiseUntil = 0;

  const placeFrame = (): void => {
    frame.style.left = `${cx - frameW / 2}px`;
    frame.style.width = `${frameW}px`;
    frame.style.top = `${cy - frameH / 2}px`;
    frame.style.height = `${frameH}px`;
    status.style.top = `${cy}px`;
    if (frame.style.visibility === "visible") frame.style.transform = fitted.scale === 1 ? "none" : `scale(${fitted.scale})`;
  };
  // The close button sits on the horizon, up and to the right.
  const placeClose = (r: number): void => {
    closeButton.style.left = `${cx + r * Math.SQRT1_2 - 18}px`;
    closeButton.style.top = `${cy - r * Math.SQRT1_2 - 18}px`;
  };
  placeFrame();
  placeClose(targetR);

  overlay.append(lens.element, scrim, canvas, frame, status, closeButton);
  const previouslyFocused = doc.activeElement instanceof win.HTMLElement ? doc.activeElement : null;
  const wasInert = body.inert;
  const pageOverflow = html.style.getPropertyValue("overflow");
  const overflowPriority = html.style.getPropertyPriority("overflow");

  let disposed = false;
  let phase: Phase = "opening";
  const animation = createAnimation(
    from, surface, lens, () => ({ vw, vh, cx, cy, targetR }), () => phase, placeClose, reduced, now, raf,
  );
  const { scene, draw, wake } = animation;

  // ── The frame's life ─────────────────────────────────────────────
  let ready = false;
  let revealTimer = 0;
  const reveal = (): void => {
    if (phase !== "open" || frame.style.visibility === "visible") return;
    const wait = promiseUntil - now();
    if (wait > 0) {
      revealTimer = win.setTimeout(reveal, wait);
      return;
    }
    unsay();
    frame.style.visibility = "visible";
    closeButton.style.opacity = "1";
    revealTimer = win.setTimeout(() => {
      if (phase !== "open") return;
      frame.style.opacity = "1";
      frame.style.transform = fitted.scale === 1 ? "none" : `scale(${fitted.scale})`;
    }, reduced ? 0 : 160);
    frame.focus();
  };
  const openedAt = win.setTimeout(
    () => {
      if (phase !== "opening") return;
      phase = "open";
      body.inert = true;
      say("lock", "Your identity,", "protected by One.", "Encrypted on your devices. Nothing is shared without your approval.");
      promiseUntil = now() + PROMISE_MS;
      if (ready) reveal();
    },
    reduced ? 200 : OPEN_MS * 0.9,
  );

  // The provider never answered: it refused the framing, or is not there.
  const fallback = win.setTimeout(() => {
    if (ready || phase === "closing" || phase === "leaving") return;
    teardown();
    navigateFallback(true);
  }, readyTimeoutMs);

  // The sign-in page grew or shrank: the hole (and its lens) follows it.
  const resizeTo = (h: number): void => {
    if (phase === "closing" || phase === "leaving") return;
    let next = Math.max(300, Math.round(h));
    if (Math.abs(next - contentH) < 2) return;
    const wider = widerFor(next);
    if (wider !== null) {
      // Wider first; the sign-in reflows and says how tall it is now. Until
      // it does, its height is guessed from the same text in the new width.
      next = Math.max(300, Math.round((next * frameW) / wider));
      frameW = wider;
    }
    contentH = next;
    fitted = fit(contentH);
    frameH = fitted.height;
    const nextR = fitted.r;
    placeFrame();
    if (Math.abs(nextR - targetR) >= 1) {
      targetR = nextR;
      lens.refresh();
    }
    if (reduced) {
      scene.r = targetR;
      placeClose(targetR);
      draw();
    } else {
      wake();
    }
  };

  const onMessage = portalMessages(frame, issuer, {
    ready() {
      if (ready) return;
      ready = true;
      win.clearTimeout(fallback);
      if (phase === "open") reveal();
    },
    resize: resizeTo,
    close,
    leave,
  });
  win.addEventListener("message", onMessage);

  // The window changed size: everything is laid out again; a window too
  // small for the hole now goes to the sign-in page itself.
  let relayoutTimer = 0;
  const relayout = (): void => {
    if (phase === "closing" || phase === "leaving") return;
    if (!portalSuits(win)) {
      phase = "leaving";
      teardown();
      navigateFallback(false);
      return;
    }
    vw = win.innerWidth;
    vh = win.innerHeight;
    cx = vw / 2;
    cy = vh / 2;
    frameW = Math.min(Math.max(FRAME_WIDTH, frameW), vw - 48);
    maxR = radiusAvailable(win);
    const wider = widerFor(contentH);
    if (wider !== null) frameW = wider;
    canvas.width = Math.floor(vw * dpr);
    canvas.height = Math.floor(vh * dpr);
    ctx?.setTransform(dpr, 0, 0, dpr, 0, 0);
    fitted = fit(contentH);
    frameH = fitted.height;
    targetR = fitted.r;
    placeFrame();
    lens.refresh();
    if (phase === "open") {
      scene.x = cx;
      scene.y = cy;
      placeClose(scene.r);
    }
    if (reduced) {
      scene.r = targetR;
      placeClose(targetR);
    }
    wake();
    if (reduced) draw();
  };
  const onWindowResize = (): void => {
    win.clearTimeout(relayoutTimer);
    relayoutTimer = win.setTimeout(relayout, 120);
  };
  win.addEventListener("resize", onWindowResize);

  const onKey = (event: KeyboardEvent): void => {
    if (event.key === "Escape") {
      event.preventDefault();
      close();
    }
  };
  doc.addEventListener("keydown", onKey);
  closeButton.addEventListener("click", () => close());
  // A click outside the hole closes it, as on any dialog.
  scrim.addEventListener("click", (event) => {
    if (phase !== "open") return;
    if (Math.hypot(event.clientX - cx, event.clientY - cy) > scene.r) close();
  });

  let exitTimer = 0;
  let statusTimer = 0;
  const onShow = (event: PageTransitionEvent): void => {
    if (event.persisted) teardown();
  };
  win.addEventListener("pagehide", teardown);
  win.addEventListener("pageshow", onShow);

  function navigateFallback(animate: boolean): void {
    const giveBack = animate ? beginHandoff(from, { document: doc }) : null;
    try {
      win.location.assign(href);
    } catch {
      giveBack?.();
    }
  }

  function teardown(): void {
    if (disposed) return;
    disposed = true;
    phase = "closing";
    win.removeEventListener("pagehide", teardown);
    win.removeEventListener("pageshow", onShow);
    win.clearTimeout(exitTimer);
    win.clearTimeout(statusTimer);
    win.clearTimeout(revealTimer);
    animation.stop();
    win.clearTimeout(openedAt);
    win.clearTimeout(fallback);
    win.removeEventListener("message", onMessage);
    win.removeEventListener("resize", onWindowResize);
    win.clearTimeout(relayoutTimer);
    doc.removeEventListener("keydown", onKey);
    overlay.remove();
    lens.dispose();
    html.style.setProperty("overflow", pageOverflow, overflowPriority);
    body.inert = wasInert;
    previouslyFocused?.focus({ preventScroll: true });
  }

  function close(): void {
    if (phase === "closing" || phase === "leaving") return;
    phase = "closing";
    win.removeEventListener("message", onMessage);
    body.inert = wasInert;
    closeButton.style.opacity = "0";
    status.style.opacity = "0";
    frame.style.transition = "opacity 140ms ease-in";
    frame.style.opacity = "0";
    scrim.style.transition = `opacity ${reduced ? 150 : CLOSE_MS}ms ease-in`;
    scrim.style.opacity = "0";
    if (reduced) {
      canvas.style.opacity = "0";
      exitTimer = win.setTimeout(teardown, 160);
      return;
    }
    animation.close();
    exitTimer = win.setTimeout(teardown, CLOSE_MS + 40);
  }

  function leave(to: string): void {
    phase = "leaving";
    win.removeEventListener("message", onMessage);
    win.clearTimeout(fallback);
    closeButton.style.opacity = "0";
    frame.style.transition = "opacity 220ms ease-in";
    frame.style.opacity = "0";
    unsay();
    statusTimer = win.setTimeout(() => say("check", "Returning to", "the app."), reduced ? 0 : 60);
    if (!reduced) animation.leave();
    // A blocked or same-document navigation may never fire pagehide.
    exitTimer = win.setTimeout(teardown, 5000);
    try {
      win.location.assign(to);
    } catch {
      teardown();
    }
  }

  try {
    html.style.overflow = "hidden";
    html.append(overlay);
    raf(() => (scrim.style.opacity = "1"));
    animation.start();
  } catch {
    teardown();
    return null;
  }
  return { close };
}

const portalAttached = new WeakSet<EventTarget>();

/**
 * Open the portal when a click inside `root` follows a sign-in link in this
 * tab and `root` (or the link) says `transition="portal"`. Where the portal
 * does not suit the screen, the link is followed as usual, with the handoff.
 * Returns a function that detaches it.
 */
export function attachSignInPortal(root: Element, options: SignInPortalOptions = {}): () => void {
  if (portalAttached.has(root)) return () => undefined;
  portalAttached.add(root);
  const onClick = (event: Event): void => {
    if (!(event instanceof MouseEvent) || !(event.target instanceof Element)) return;
    const link = event.target.closest("a");
    if (!link || !root.contains(link)) return;
    if ((root.getAttribute("transition") ?? link.getAttribute("data-transition")) !== "portal") return;
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const target = link.getAttribute("target") ?? link.ownerDocument.querySelector("base[target]")?.getAttribute("target");
    if ((target && target.toLowerCase() !== "_self") || link.hasAttribute("download")) return;
    if (link.getAttribute("aria-disabled") === "true") {
      event.preventDefault();
      return;
    }
    if (!link.getAttribute("href")) return;
    const win = root.ownerDocument.defaultView;
    if (!win || !portalSuits(win)) return; // the handoff plays instead
    const issuer = root.getAttribute("issuer") ?? options.issuer;
    if (openSignInPortal(link, link.href, { ...options, ...(issuer ? { issuer } : {}) })) event.preventDefault();
  };
  root.addEventListener("click", onClick);
  return () => {
    portalAttached.delete(root);
    root.removeEventListener("click", onClick);
  };
}
