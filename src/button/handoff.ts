/**
 * The handoff from the button to the sign-in page.
 *
 * A click on the button grows a circle of the sign-in page's ground (the
 * dark of space) out of the button's mark until it covers the page. The
 * sign-in page (oauth.ultidem.com) opens on that same ground and opens the
 * hole the sign-in sits in, so the person sees one motion from the button
 * into the page. A cross-site View Transition cannot do this: browsers run
 * those only between pages of one origin.
 *
 * A click on the button's link waits a moment (HOLD_MS) before following
 * it, so the dark is seen to fill the screen: without the wait a fast
 * network replaced the page before the motion had begun. The wait is
 * decided after every other listener on the page has had the click (a
 * one-off listener on the window, which runs last), so a page that cancels
 * the click still gets nothing. Nothing plays, and nothing waits, for a
 * click that opens a new tab or window (modifier keys, middle button,
 * `target`, `download`), for a click the page cancels, for a disabled link,
 * for people who ask for reduced motion, or where the browser lacks the Web
 * Animations API. The cover comes off when the page is shown again from the
 * back/forward cache, and after a time limit if no navigation follows.
 *
 * The cover is styled inline from script, so it adds nothing to the
 * stylesheet and is not blocked by a Content Security Policy that limits
 * `<style>` elements (CSSOM style changes are not inline-style sources).
 */

/** The sign-in page's ground: the first frame oauth.ultidem.com paints. */
export const SIGN_IN_HANDOFF_GROUND = "#0a0418";

const COVER_ID = "one-signin-handoff";
const DURATION_MS = 800;
/** How long a click on the link waits before following it: the dark has nearly filled the screen by then. */
const HOLD_MS = 700;
const EASING = "cubic-bezier(0.2, 0.7, 0.2, 1)";
/** If no navigation has replaced the page by then, give the page back. */
const GIVE_BACK_MS = 15_000;

/** Motion and navigation settings for a sign-in handoff. */
export type SignInHandoffOptions = {
  /** Default: the element's own document. */
  document?: Document;
};

const prefersReducedMotion = (win: Window | null): boolean =>
  typeof win?.matchMedia === "function" && win.matchMedia("(prefers-reduced-motion: reduce)").matches;

/**
 * Play the handoff from `from` (the button, or its mark), now. Call it just
 * before you navigate to the sign-in route yourself, for a `<button>` that
 * has no `href`. Returns `false`, having changed nothing, when it does not
 * play: reduced motion, no Web Animations API, or a handoff already showing.
 */
export function playSignInHandoff(from: Element, options: SignInHandoffOptions = {}): boolean {
  return beginHandoff(from, options) !== null;
}

/** Start the cover and return its cleanup for a blocked navigation. */
export function beginHandoff(from: Element, options: SignInHandoffOptions = {}): (() => void) | null {
  const doc = options.document ?? from.ownerDocument;
  const win = doc.defaultView;
  const body = doc.body;
  if (!win || !body || doc.getElementById(COVER_ID)) return null;
  if (typeof body.animate !== "function" || prefersReducedMotion(win)) return null;

  const mark = from.querySelector(".one-signin__mark") ?? from;
  const r = mark.getBoundingClientRect();
  const vw = win.innerWidth;
  const vh = win.innerHeight;
  const cx = r.left + r.width / 2;
  const cy = r.top + r.height / 2;
  const startRadius = Math.max(r.width, r.height) / 2 || 9;
  const endRadius = Math.ceil(Math.hypot(Math.max(cx, vw - cx), Math.max(cy, vh - cy))) + 2;

  const cover = doc.createElement("div");
  cover.id = COVER_ID;
  cover.setAttribute("aria-hidden", "true");
  Object.assign(cover.style, {
    position: "fixed",
    inset: "0",
    zIndex: "2147483647",
    background: SIGN_IN_HANDOFF_GROUND,
    clipPath: `circle(${startRadius}px at ${cx}px ${cy}px)`,
    pointerEvents: "auto",
  });

  const timing: KeyframeAnimationOptions = { duration: DURATION_MS, easing: EASING, fill: "forwards" };
  try {
    body.append(cover);
    cover.animate(
      [
        { clipPath: `circle(${startRadius}px at ${cx}px ${cy}px)` },
        { clipPath: `circle(${endRadius}px at ${cx}px ${cy}px)` },
      ],
      timing,
    );
  } catch {
    cover.remove();
    return null;
  }

  let timer: number | undefined;
  const giveBack = (): void => {
    if (timer !== undefined) win.clearTimeout(timer);
    win.removeEventListener("pageshow", onShow);
    cover.remove();
  };
  // Back to this page from the back/forward cache: it was frozen covered.
  const onShow = (event: PageTransitionEvent): void => {
    if (event.persisted) giveBack();
  };
  win.addEventListener("pageshow", onShow);
  timer = win.setTimeout(giveBack, GIVE_BACK_MS);
  return giveBack;
}

/** True for a click that follows `link` in this tab, as the browser would. */
const followsInThisTab = (event: MouseEvent, link: HTMLAnchorElement): boolean => {
  if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return false;
  const target = link.getAttribute("target") ?? link.ownerDocument.querySelector("base[target]")?.getAttribute("target");
  if (target && target.toLowerCase() !== "_self") return false;
  if (link.hasAttribute("download")) return false;
  return Boolean(link.getAttribute("href"));
};

const attached = new WeakSet<EventTarget>();

/**
 * Play the handoff when a click inside `root` follows a link in this tab,
 * and follow the link once the dark has nearly filled the screen. `root` is a
 * sign-in link itself or an element holding one; a `transition="none"`
 * attribute on it turns the handoff off. Returns a function that detaches
 * it. The decision is taken last, once the click has reached every other
 * listener, so a page that cancels the click (a client-side router) gets no
 * cover and no wait.
 */
export function attachSignInHandoff(root: Element, options: SignInHandoffOptions = {}): () => void {
  if (attached.has(root)) return () => undefined;
  attached.add(root);
  const onClick = (event: Event): void => {
    if (!(event instanceof MouseEvent) || !(event.target instanceof Element)) return;
    const link = event.target.closest("a");
    if (!link || !root.contains(link)) return;
    if (link.getAttribute("aria-disabled") === "true") {
      event.preventDefault();
      return;
    }
    if (!followsInThisTab(event, link)) return;
    const transition = root.getAttribute("transition") ?? link.getAttribute("data-transition");
    // "portal" is handled by attachSignInPortal, which falls back to the
    // handoff itself where the portal does not suit the screen.
    if (transition === "none" || (transition === "portal" && event.defaultPrevented)) return;
    const win = root.ownerDocument.defaultView;
    if (!win) return;
    // The window is the click's last stop: a listener added to it now runs
    // after every listener the page has, on the document and the window.
    const decide = (last: Event): void => {
      if (last !== event) return;
      win.removeEventListener("click", decide);
      if (event.defaultPrevented) return;
      const giveBack = beginHandoff(link, options);
      if (!giveBack) return;
      event.preventDefault();
      const href = link.href;
      win.setTimeout(() => {
        try {
          win.location.assign(href);
        } catch {
          giveBack();
        }
      }, HOLD_MS);
    };
    win.addEventListener("click", decide);
    // A click that never reaches the window (propagation stopped): drop the listener.
    win.setTimeout(() => win.removeEventListener("click", decide), 0);
  };
  root.addEventListener("click", onClick);
  return () => {
    attached.delete(root);
    root.removeEventListener("click", onClick);
  };
}
