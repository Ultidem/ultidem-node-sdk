// @vitest-environment happy-dom
// @vitest-environment-options {"settings":{"navigation":{"disableMainFrameNavigation":true},"disableIframePageLoading":true}}
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PORTAL_MESSAGE } from "../src/button/portal.js";
import { createSignInButton, openSignInPortal, portalSuits } from "../src/button/index.js";
import { drawsWithoutGpu, forgetGpu } from "../src/button/portal.js";

const ISSUER = "https://oauth.example";

const setScreen = (width: number, height: number): void => {
  Object.defineProperty(window, "innerWidth", { configurable: true, value: width });
  Object.defineProperty(window, "innerHeight", { configurable: true, value: height });
};

beforeEach(() => {
  setScreen(1440, 900);
  vi.useFakeTimers();
});

afterEach(() => {
  forgetGpu();
  window.dispatchEvent(new Event("pagehide"));
  document.body.innerHTML = "";
  document.body.removeAttribute("style");
  document.documentElement.removeAttribute("style");
  document.body.inert = false;
  vi.restoreAllMocks();
  vi.useRealTimers();
});

const open = () => {
  const button = createSignInButton({ href: "/login", transition: "portal", issuer: ISSUER });
  document.body.append(button);
  button.focus();
  const portal = openSignInPortal(button, "https://app.example/login", { issuer: ISSUER });
  const overlay = document.getElementById("one-signin-portal");
  const frame = overlay?.querySelector("iframe") ?? null;
  return { button, portal, overlay, frame };
};

/** A message as the frame would post it: from its window, at an origin. */
const fromFrame = (frame: HTMLIFrameElement, origin: string, data: unknown): void => {
  window.dispatchEvent(new MessageEvent("message", { data, origin, source: frame.contentWindow }));
};

describe("the sign-in portal", () => {
  it.each(["portal", "handoff"] as const)("respects inherited link targets for %s", transition => {
    const base = document.createElement("base");
    base.target = "_blank";
    document.head.append(base);
    try {
      const link = createSignInButton({ href: "/login", transition, issuer: ISSUER });
      document.body.append(link);
      const click = new MouseEvent("click", { bubbles: true, cancelable: true });
      link.dispatchEvent(click);
      expect(click.defaultPrevented).toBe(false);
    } finally { base.remove(); }
  });

  it("falls back when SVG construction fails", () => {
    const button = document.createElement("a");
    vi.spyOn(document, "createElementNS").mockImplementation(() => { throw new Error("no SVG"); });
    expect(openSignInPortal(button, "/login")).toBeNull();
    expect(document.getElementById("one-signin-portal")).toBeNull();
  });

  it("restores inline priorities", () => {
    document.documentElement.style.setProperty("overflow", "auto", "important");
    document.body.style.setProperty("filter", "blur(1px)", "important");
    open();
    window.dispatchEvent(new Event("pagehide"));
    expect(document.documentElement.style.getPropertyPriority("overflow")).toBe("important");
    expect(document.body.style.getPropertyPriority("filter")).toBe("important");
  });

  it("is offered only on a screen wide enough for the card, with a fine pointer", () => {
    expect(portalSuits(window)).toBe(true);
    setScreen(600, 900);
    expect(portalSuits(window)).toBe(false);
    setScreen(1440, 480);
    expect(portalSuits(window)).toBe(false);
  });

  it("is not offered where the hole could not hold the sign-in with room: a laptop goes to the sign-in page", () => {
    setScreen(1280, 800);
    expect(portalSuits(window)).toBe(false);
    setScreen(1920, 1080);
    expect(portalSuits(window)).toBe(true);
  });

  it("goes to the sign-in page if the window shrinks too small while it is open", () => {
    const assign = vi.spyOn(window.location, "assign").mockImplementation(() => undefined);
    open();
    setScreen(1280, 720);
    window.dispatchEvent(new Event("resize"));
    vi.advanceTimersByTime(200);
    expect(assign).toHaveBeenCalledWith("https://app.example/login");
    expect(document.getElementById("one-signin-portal")).toBeNull();
  });

  it("opens a named modal dialog beside <body>, framing the app's sign-in route", () => {
    const { overlay, frame, portal } = open();
    expect(portal).not.toBeNull();
    expect(overlay?.parentElement).toBe(document.documentElement);
    expect(overlay?.getAttribute("role")).toBe("dialog");
    expect(overlay?.getAttribute("aria-modal")).toBe("true");
    expect(overlay?.getAttribute("aria-label")).toBe("Sign in with One");
    expect(frame?.getAttribute("src")).toBe("https://app.example/login");
    expect(frame?.title).toBe("Sign in with One");
    expect(overlay?.querySelector('button[aria-label="Close sign-in"]')).not.toBeNull();
  });

  it("needs no pause control: its edge comes to rest on its own", () => {
    const { overlay } = open();
    expect(overlay?.querySelector('button[aria-label="Pause animation"]')).toBeNull();
    expect(overlay?.querySelectorAll("button")).toHaveLength(1);
  });

  it("says what One protects as it opens, and holds the sign-in back until it has been read", () => {
    const { overlay, frame } = open();
    vi.advanceTimersByTime(1100);
    const status = overlay?.querySelector('[role="status"]');
    expect(status?.textContent).toContain("Your identity, protected by One.");
    expect(status?.textContent).toContain("Nothing is shared without your approval.");
    if (!frame) throw new Error("no frame");
    fromFrame(frame, ISSUER, { type: PORTAL_MESSAGE.ready });
    expect(frame.style.visibility).toBe("hidden");
    vi.advanceTimersByTime(1800);
    expect(frame.style.visibility).toBe("visible");
  });

  it("lays a tall sign-in out wider, not smaller, and does not flip back", () => {
    const { frame } = open();
    if (!frame) throw new Error("no frame");
    fromFrame(frame, ISSUER, { type: PORTAL_MESSAGE.resize, height: 520 });
    expect(frame.style.width).toBe("500px");
    // A tall screen (a notice above the rows): the card goes about square.
    fromFrame(frame, ISSUER, { type: PORTAL_MESSAGE.resize, height: 800 });
    expect(frame.style.width).toBe("632px");
    // It reflowed; a small step more is not worth a second layout.
    fromFrame(frame, ISSUER, { type: PORTAL_MESSAGE.resize, height: 640 });
    expect(frame.style.width).toBe("632px");
    // Shorter again (the next screen): it keeps its width.
    fromFrame(frame, ISSUER, { type: PORTAL_MESSAGE.resize, height: 420 });
    expect(frame.style.width).toBe("632px");
  });

  it("opens only one at a time", () => {
    open();
    const second = openSignInPortal(document.body, "https://app.example/login", { issuer: ISSUER });
    expect(second).toBeNull();
  });

  it("makes the page inert once open, and gives it and focus back on close", () => {
    document.documentElement.style.overflow = "auto";
    const { button, portal, frame } = open();
    vi.advanceTimersByTime(1700);
    expect(document.body.inert).toBe(true);
    frame!.focus();
    const assign = vi.spyOn(window.location, "assign").mockImplementation(() => undefined);
    portal!.close();
    fromFrame(frame!, ISSUER, { type: PORTAL_MESSAGE.redirect, redirectTo: "https://app.example/callback" });
    vi.advanceTimersByTime(700);
    expect(assign).not.toHaveBeenCalled();
    expect(document.getElementById("one-signin-portal")).toBeNull();
    expect(document.body.inert).toBe(false);
    expect(document.documentElement.style.overflow).toBe("auto");
    expect(document.activeElement).toBe(button);
  });

  it.each(["pageshow", "pagehide", "blocked", "stalled"])("restores the page on %s", (mode) => {
    const assign = vi.spyOn(window.location, "assign").mockImplementation(() => {
      if (mode === "blocked") throw new Error("blocked");
    });
    const { button, frame, overlay } = open();
    vi.advanceTimersByTime(1700);
    const redirect = { type: PORTAL_MESSAGE.redirect, redirectTo: "https://app.example/callback" };
    fromFrame(frame!, ISSUER, redirect);
    if (mode !== "blocked") {
      fromFrame(frame!, ISSUER, redirect);
      vi.advanceTimersByTime(100);
      expect(overlay!.textContent).toContain("Returning to");
    }
    expect(assign).toHaveBeenCalledTimes(1);
    if (mode === "stalled") vi.advanceTimersByTime(10000);
    else window.dispatchEvent(Object.assign(new Event(mode), { persisted: true }));
    expect(overlay!.isConnected).toBe(false);
    expect(document.body.inert).toBe(false);
    expect(document.documentElement.style.overflow).toBe("");
    expect(document.activeElement).toBe(button);
  });

  it("leaves navigation available when a second portal cannot open", () => {
    const { button } = open();
    const click = new MouseEvent("click", { bubbles: true, cancelable: true });
    button.dispatchEvent(click);
    expect(!click.defaultPrevented || document.getElementById("one-signin-handoff") !== null).toBe(true);
  });

  it("obeys only the provider, from its own frame", () => {
    const { frame } = open();
    if (!frame) throw new Error("no frame");
    const assign = vi.spyOn(window.location, "assign").mockImplementation(() => undefined);
    const redirect = { type: PORTAL_MESSAGE.redirect, redirectTo: "https://app.example/callback?code=c" };
    // The wrong origin, and the right origin from another window: ignored.
    fromFrame(frame, "https://evil.example", redirect);
    window.dispatchEvent(new MessageEvent("message", { data: redirect, origin: ISSUER, source: window }));
    expect(assign).not.toHaveBeenCalled();
    // A redirect that is not http(s): ignored.
    fromFrame(frame, ISSUER, { type: PORTAL_MESSAGE.redirect, redirectTo: "javascript:alert(1)" });
    expect(assign).not.toHaveBeenCalled();
    // The provider's own: the page goes there.
    fromFrame(frame, ISSUER, redirect);
    expect(assign).toHaveBeenCalledWith("https://app.example/callback?code=c");
  });

  it("navigates instead when the provider never says it is showing", () => {
    const assign = vi.spyOn(window.location, "assign").mockImplementation(() => undefined);
    open();
    vi.advanceTimersByTime(6100);
    expect(assign).toHaveBeenCalledWith("https://app.example/login");
    expect(document.getElementById("one-signin-portal")).toBeNull();
  });

  it("removes the fallback cover when navigation throws", () => {
    vi.spyOn(window.location, "assign").mockImplementation(() => { throw Error("blocked"); });
    const { button } = open();
    vi.advanceTimersByTime(6100);
    expect(document.getElementById("one-signin-handoff")).toBeNull();
    expect(document.getElementById("one-signin-portal")).toBeNull();
    expect(document.activeElement).toBe(button);
    expect(document.body.inert).toBe(false);
  });

  it("rolls back a failed opening and lets the link proceed", () => {
    const link = createSignInButton({ href: "#login", transition: "portal" });
    document.body.append(link);
    vi.spyOn(link, "animate").mockImplementation(() => { throw Error("unavailable"); });
    const click = new MouseEvent("click", { bubbles: true, cancelable: true });
    link.dispatchEvent(click);
    expect(document.getElementById("one-signin-portal")).toBeNull();
    expect(document.documentElement.style.overflow).toBe("");
    expect(document.getElementById("one-signin-handoff")).not.toBeNull();
  });

  it("does not open on a small screen: the redirect plays instead", () => {
    setScreen(500, 800);
    const button = createSignInButton({ href: "/login", transition: "portal", issuer: ISSUER });
    document.body.append(button);
    const click = new MouseEvent("click", { bubbles: true, cancelable: true, button: 0 });
    button.dispatchEvent(click);
    expect(document.getElementById("one-signin-portal")).toBeNull();
    // The handoff, which holds the click while the dark grows.
    expect(document.getElementById("one-signin-handoff")).not.toBeNull();
    document.getElementById("one-signin-handoff")?.remove();
  });

  it("claims the click on a wide screen", () => {
    const button = createSignInButton({ href: "/login", transition: "portal", issuer: ISSUER });
    document.body.append(button);
    const click = new MouseEvent("click", { bubbles: true, cancelable: true, button: 0 });
    button.dispatchEvent(click);
    expect(click.defaultPrevented).toBe(true);
    expect(document.getElementById("one-signin-portal")).not.toBeNull();
  });

  it("stops animating once the hole has opened: nothing moves round the ring", () => {
    const { frame } = open();
    if (!frame) throw new Error("no frame");
    fromFrame(frame, ISSUER, { type: PORTAL_MESSAGE.ready });
    vi.advanceTimersByTime(3000);
    const raf = vi.spyOn(window, "requestAnimationFrame");
    vi.advanceTimersByTime(2000);
    expect(raf).not.toHaveBeenCalled();
  });
});

describe("the portal lens", () => {
  const scrimOf = (overlay: HTMLElement | null) => overlay!.querySelector<HTMLElement>("div[aria-hidden]")!;
  const checkDimmed = ({ overlay, portal }: ReturnType<typeof open>) => {
    const scrim = scrimOf(overlay);
    const check = () => {
      expect(scrim.style.background.replaceAll(" ", "")).toBe("rgba(8,5,20,0.68)");
      expect(scrim.style.transition).toMatch(/^opacity [^,]+$/);
      expect(document.body.style.filter).toBe("");
      for (const el of [overlay!, scrim, overlay!.querySelector("canvas")!, overlay!.querySelector("iframe")!]) {
        expect(el.style.backdropFilter || el.style.getPropertyValue("-webkit-backdrop-filter")).toBe("");
        expect(el.style.filter).toBe("");
      }
    };
    check();
    vi.advanceTimersByTime(1200);
    check();
    expect(scrim.style.opacity).toBe("1");
    portal!.close();
    expect(scrim.style.opacity).toBe("0");
    check();
    vi.advanceTimersByTime(720);
    check();
    expect(overlay!.isConnected).toBe(false);
  };

  const warped = () => document.body.style.filter.includes("url(");
  const withGpu = (agent = "Chrome/130", delay = () => 16) => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue(agent);
    const gl = { getExtension: () => null, getParameter: () => "NVIDIA" };
    const map = {
      createImageData: (w: number, h: number) => ({ data: new Uint8ClampedArray(w * h * 4) }),
      putImageData: vi.fn(),
    };
    const ask = vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockImplementation(function (this: HTMLCanvasElement, kind) {
      // Only the offscreen lens map needs a 2D context.
      return (kind === "webgl" ? gl : this.hasAttribute("aria-hidden") ? null : map) as RenderingContext | null;
    });
    vi.spyOn(HTMLCanvasElement.prototype, "toDataURL").mockReturnValue("data:image/png;base64,AA==");
    vi.spyOn(window, "requestAnimationFrame").mockImplementation((fn) =>
      window.setTimeout(() => fn(performance.now()), delay()),
    );
    vi.spyOn(window, "cancelAnimationFrame").mockImplementation(id => window.clearTimeout(id));
    return { ...open(), ask };
  };

  it.each(["Firefox/130", "Version/18.0 Safari/605.1", "CriOS/130 Mobile Safari/604.1", ""])(
    "dims the page and skips WebGL for %j",
    (agent) => {
      const result = withGpu(agent);
      checkDimmed(result);
      expect(result.ask.mock.calls.every(([kind]) => kind === "2d")).toBe(true);
    },
  );

  it("dims the page in Chromium without a GPU", () => {
    vi.spyOn(navigator, "userAgent", "get").mockReturnValue("Chrome/130");
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    checkDimmed(open());
  });

  it("dims the page with reduced motion even in Chromium with a GPU", () => {
    const media = window.matchMedia("(prefers-reduced-motion: reduce)");
    vi.spyOn(media, "matches", "get").mockReturnValue(true);
    const matchMedia = window.matchMedia.bind(window);
    vi.spyOn(window, "matchMedia").mockImplementation((query) => query === media.media ? media : matchMedia(query));
    checkDimmed(withGpu());
  });

  it.each(["Chrome/130", "Chrome/130 Safari/537.36 Edg/130", "Chromium/130"])("warps with a GPU in %s", (agent) => {
    const { overlay, portal } = withGpu(agent);
    const scrim = scrimOf(overlay);
    expect(scrim.style.backdropFilter).toBe("blur(1.5px) saturate(1.1)");
    vi.advanceTimersByTime(1200);
    expect(warped()).toBe(true);
    expect(scrim.style.backdropFilter).toBe("blur(1.5px) saturate(1.1)");
    portal!.close();
    vi.advanceTimersByTime(700);
    expect(warped()).toBe(false);
  });

  it("drops slow warped frames during opening and remembers on reopen", () => {
    const result = withGpu("Chrome/130", () => (warped() ? 80 : 16));
    expect(scrimOf(result.overlay).style.backdropFilter).toContain("blur");
    vi.advanceTimersByTime(1200);
    checkDimmed(result);
    checkDimmed(open());
  });

  it("keeps the warp through one stall", () => {
    let frames = 0;
    withGpu("Chrome/130", () => (warped() && ++frames === 3 ? 160 : 16));
    vi.advanceTimersByTime(1200);
    expect(warped()).toBe(true);
  });

  it("ignores slow frames before the filter is applied", () => {
    withGpu("Chrome/130", () => (warped() ? 16 : 55));
    vi.advanceTimersByTime(1200);
    expect(warped()).toBe(true);
  });
});

describe("telling a GPU from a software renderer", () => {
  const renderer = (name: string) => {
    const gl = {
      RENDERER: 0x1f01,
      getExtension: (ext: string) => (ext === "WEBGL_debug_renderer_info" ? { UNMASKED_RENDERER_WEBGL: 0x9246 } : null),
      getParameter: (p: number) => (p === 0x9246 ? name : "WebKit WebGL"),
    };
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(gl as unknown as RenderingContext);
  };

  it("is a GPU when hardware WebGL is there", () => {
    renderer("ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)");
    expect(drawsWithoutGpu(window)).toBe(false);
  });

  it.each(["Google SwiftShader", "llvmpipe (LLVM 15.0.7, 256 bits)", "Microsoft Basic Render Driver"])(
    "is software when the renderer is %s",
    (name) => {
      renderer(name);
      expect(drawsWithoutGpu(window)).toBe(true);
    },
  );

  it("is software when the browser refuses a hardware context", () => {
    const ask = vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    expect(drawsWithoutGpu(window)).toBe(true);
    expect(ask).toHaveBeenCalledWith("webgl", { failIfMajorPerformanceCaveat: true });
  });

  it("asks once per page", () => {
    renderer("ANGLE (Apple, Apple M2, OpenGL 4.1)");
    drawsWithoutGpu(window);
    const ask = vi.spyOn(HTMLCanvasElement.prototype, "getContext");
    ask.mockClear();
    expect(drawsWithoutGpu(window)).toBe(false);
    expect(ask).not.toHaveBeenCalled();
  });
});

it.each([512, 4096])("normalizes %i trailing issuer slashes without a regex scan", n => {
  const issuer = ISSUER + "/".repeat(n);
  const replace = vi.spyOn(String.prototype, "replace");
  const portal = openSignInPortal(document.body, "https://app.example/login", { issuer });
  const scans = replace.mock.contexts.filter(text => String(text) === issuer).length;
  replace.mockRestore();
  expect(scans).toBe(0);
  expect(portal).not.toBeNull();
  const frame = document.querySelector("#one-signin-portal iframe") as HTMLIFrameElement;
  fromFrame(frame, ISSUER, { type: PORTAL_MESSAGE.ready });
  vi.advanceTimersByTime(3000);
  expect(frame.style.visibility).toBe("visible");
});
