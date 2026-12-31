/**
 * @ultidem/sdk/button: the standard "Sign in with One" button.
 *
 * Guidelines: https://developer.ultidem.com/docs/sign-in-button
 *
 * The button is one element plus one stylesheet. The ring is drawn in CSS, so
 * it needs no script, font or image at run time and nothing calls Ultidem when
 * the page opens. Pick the way in that suits the app:
 *
 *   - a bundler: `import "@ultidem/sdk/button/one-signin.css"`, then render
 *     `<a class={signInButtonClass()} href="/login">` with the mark span inside,
 *     or use the custom element;
 *   - any framework, or none: `defineSignInButtonElement()` once, then
 *     `<one-signin-button href="/login"></one-signin-button>`;
 *   - server-rendered HTML: `signInButtonHtml({ href: "/login" })`, and serve
 *     the stylesheet yourself.
 *
 * A link built by `createSignInButton()` or `<one-signin-button>` hands off
 * to the sign-in page: a circle of the page's ground grows from the button to
 * cover the page, and the link is followed (see `playSignInHandoff`).
 * `transition: "none"` (or the `transition="none"` attribute) turns it off;
 * `"portal"` opens the sign-in page inside yours (see `openSignInPortal`).
 *
 * Importing this module touches no DOM, so it is safe on a server.
 */
import { SIGN_IN_BUTTON_CSS } from "./styles.js";
import { attachSignInHandoff } from "./handoff.js";
import { attachSignInPortal } from "./portal.js";

export { SIGN_IN_BUTTON_CSS };
export {
  attachSignInHandoff,
  playSignInHandoff,
  type SignInHandoffOptions,
} from "./handoff.js";
export {
  attachSignInPortal,
  openSignInPortal,
  portalSuits,
  type SignInPortal,
  type SignInPortalOptions,
} from "./portal.js";

/** Color scheme for the sign-in button. */
export type SignInButtonTheme = "light" | "dark";
/** Corner style for the button. */
export type SignInButtonShape = "pill" | "rect";
/** Preset height for the button. */
export type SignInButtonSize = "small" | "medium" | "large";
/** The words on the button. `icon` is the ring alone, labeled for screen readers. */
export type SignInButtonText = "signin" | "signup" | "continue" | "icon";

/** Presentation settings shared by button renderers. */
export type SignInButtonOptions = {
  /** Default `light`. Use `dark` on dark pages. */
  theme?: SignInButtonTheme;
  /** Default `pill`. */
  shape?: SignInButtonShape;
  /** Default `medium` (40px). `large` is 44px, `small` 32px. */
  size?: SignInButtonSize;
  /** Default `signin`. */
  text?: SignInButtonText;
  /** Fill the container's width. Ignored for `icon`. */
  block?: boolean;
};

const LABEL_VALUES = {
  signin: "Sign in with One",
  signup: "Sign up with One",
  continue: "Continue with One",
  icon: "Sign in with One",
} as const;

/** The only words the button carries. */
export const SIGN_IN_BUTTON_LABELS: Readonly<typeof LABEL_VALUES> = Object.freeze(LABEL_VALUES);

const THEMES: readonly string[] = ["light", "dark"];
const SHAPES: readonly string[] = ["pill", "rect"];
const SIZES: readonly string[] = ["small", "medium", "large"];
const TEXTS: readonly string[] = ["signin", "signup", "continue", "icon"];

/** An unknown value falls back to the default instead of producing a class the stylesheet lacks. */
const pick = <T extends string>(value: unknown, allowed: readonly string[], fallback: T): T =>
  typeof value === "string" && allowed.includes(value) ? (value as T) : fallback;

const normalise = (o: SignInButtonOptions = {}): Required<SignInButtonOptions> => ({
  theme: pick<SignInButtonTheme>(o.theme, THEMES, "light"),
  shape: pick<SignInButtonShape>(o.shape, SHAPES, "pill"),
  size: pick<SignInButtonSize>(o.size, SIZES, "medium"),
  text: pick<SignInButtonText>(o.text, TEXTS, "signin"),
  block: o.block === true,
});

/** The class list for the button element, e.g. `"one-signin one-signin--dark"`. */
export function signInButtonClass(options: SignInButtonOptions = {}): string {
  const o = normalise(options);
  const c = ["one-signin"];
  if (o.theme !== "light") c.push(`one-signin--${o.theme}`);
  if (o.shape === "rect") c.push("one-signin--rect");
  if (o.size !== "medium") c.push(`one-signin--${o.size}`);
  if (o.text === "icon") c.push("one-signin--icon");
  else if (o.block) c.push("one-signin--block");
  return c.join(" ");
}

/** The class of the ring inside the button. */
export const SIGN_IN_BUTTON_MARK_CLASS = "one-signin__mark";

/** The words for these options. For `icon` this is the accessible name, not visible text. */
export function signInButtonLabel(options: SignInButtonOptions = {}): string {
  return SIGN_IN_BUTTON_LABELS[normalise(options).text];
}

const escapeAttr = (value: string): string =>
  value.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/**
 * The button as an HTML string: an `<a>` to `href`, the route in your app that
 * starts the OAuth redirect. For server-rendered pages; serve the stylesheet too.
 */
export function signInButtonHtml(options: SignInButtonOptions & { href: string }): string {
  const o = normalise(options);
  const cls = signInButtonClass(o);
  const mark = `<span class="${SIGN_IN_BUTTON_MARK_CLASS}" aria-hidden="true"></span>`;
  const href = escapeAttr(options.href);
  if (o.text === "icon") {
    return `<a class="${cls}" href="${href}" aria-label="${SIGN_IN_BUTTON_LABELS.icon}">${mark}</a>`;
  }
  return `<a class="${cls}" href="${href}">${mark}${SIGN_IN_BUTTON_LABELS[o.text]}</a>`;
}

const STYLE_ID = "one-signin-styles";

/**
 * Put the stylesheet in the page as a `<style>`, once. Not needed when the app
 * already loads `one-signin.css`. Under a Content Security Policy that limits
 * inline styles, pass the page's style nonce, or load the file instead.
 */
export function installSignInButtonStyles(doc: Document = document, options: { nonce?: string | undefined } = {}): void {
  if (doc.getElementById(STYLE_ID)) return;
  const style = doc.createElement("style");
  style.id = STYLE_ID;
  if (options.nonce) style.nonce = options.nonce;
  style.textContent = SIGN_IN_BUTTON_CSS;
  (doc.head ?? doc.documentElement).appendChild(style);
}

/** DOM, navigation and styling options for a new button. */
export type CreateSignInButtonOptions = SignInButtonOptions & {
  /** Render a link to this URL. Without it the button is a `<button type="button">`. */
  href?: string;
  onClick?: (event: MouseEvent) => void;
  disabled?: boolean;
  /**
   * Default `handoff` for a link: the sign-in page's ground grows from the
   * button over the page, and the link is followed. `portal` opens the sign-in
   * page in an opening in this page, where the provider allows it and the
   * screen suits it. `none` turns both off. A `<button>` (no
   * `href`) never plays it by itself: call `playSignInHandoff()` as you navigate.
   */
  transition?: "handoff" | "portal" | "none";
  /** The provider's origin, for `transition: "portal"`. Default `https://oauth.ultidem.com`. */
  issuer?: string;
  /** Default: the global `document`. */
  document?: Document;
};

/** Fill `el` with the ring and words, and set its class and label. */
const paint = (el: HTMLElement, o: Required<SignInButtonOptions>): void => {
  const doc = el.ownerDocument;
  el.className = signInButtonClass(o);
  const mark = doc.createElement("span");
  mark.className = SIGN_IN_BUTTON_MARK_CLASS;
  mark.setAttribute("aria-hidden", "true");
  el.replaceChildren(mark);
  if (o.text === "icon") el.setAttribute("aria-label", SIGN_IN_BUTTON_LABELS.icon);
  else {
    el.removeAttribute("aria-label");
    el.append(SIGN_IN_BUTTON_LABELS[o.text]);
  }
};

function setLink(link: HTMLAnchorElement, href: string, disabled: boolean): void {
  if (disabled) {
    link.removeAttribute("href");
    link.setAttribute("role", "link");
    link.setAttribute("aria-disabled", "true");
  } else {
    link.href = href;
    link.removeAttribute("role");
    link.removeAttribute("aria-disabled");
  }
}

function blockDisabledClick(event: MouseEvent): void {
  if ((event.currentTarget as Element).getAttribute("aria-disabled") === "true") {
    event.preventDefault();
    event.stopImmediatePropagation();
  }
}

/**
 * Build the button element. It is not styled until the stylesheet is on the
 * page (`installSignInButtonStyles()` or `one-signin.css`).
 */
export function createSignInButton(options: CreateSignInButtonOptions = {}): HTMLAnchorElement | HTMLButtonElement {
  const doc = options.document ?? document;
  let el: HTMLAnchorElement | HTMLButtonElement;
  if (options.href !== undefined) {
    const a = doc.createElement("a");
    setLink(a, options.href, options.disabled === true);
    a.addEventListener("click", blockDisabledClick, true);
    el = a;
  } else {
    const b = doc.createElement("button");
    b.type = "button";
    b.disabled = options.disabled === true;
    el = b;
  }
  paint(el, normalise(options));
  const onClick = options.onClick;
  if (onClick) el.addEventListener("click", (event) => onClick(event as MouseEvent));
  if (el instanceof HTMLAnchorElement && options.transition === "portal") {
    el.setAttribute("data-transition", "portal");
    attachSignInPortal(el, options.issuer ? { issuer: options.issuer } : {});
  }
  if (el instanceof HTMLAnchorElement && options.transition !== "none") attachSignInHandoff(el);
  return el;
}

const ELEMENT_ATTRIBUTES = ["href", "theme", "shape", "size", "text", "block", "disabled"] as const;

/**
 * Register `<one-signin-button>` (or `name`), once. Attributes: `href`,
 * `theme`, `shape`, `size`, `text`, `block`, `disabled`; the same values as
 * the options. With `href` it renders a link; without, a button whose clicks
 * reach the element's own listeners. It puts the stylesheet on the page the
 * first time one connects (`nonce` attribute honoured), unless `one-signin.css`
 * is already loaded and `styles="none"` is set. A link hands off to the
 * sign-in page unless `transition="none"` is set; with `transition="portal"`
 * it opens the sign-in page inside this one, from the provider named by the
 * `issuer` attribute (default `https://oauth.ultidem.com`).
 *
 * Call it in the browser only; on a server it does nothing.
 */
export function defineSignInButtonElement(name = "one-signin-button", registry?: CustomElementRegistry): void {
  const reg = registry ?? (typeof customElements === "undefined" ? undefined : customElements);
  if (!reg || typeof HTMLElement === "undefined" || reg.get(name)) return;

  class OneSignInButtonElement extends HTMLElement {
    static get observedAttributes(): readonly string[] {
      return ELEMENT_ATTRIBUTES;
    }

    connectedCallback(): void {
      // Once per element (attach is idempotent); `transition` is read at click
      // time. The portal listener is added first so it can claim the click.
      attachSignInPortal(this);
      attachSignInHandoff(this);
      if (this.getAttribute("styles") !== "none") {
        installSignInButtonStyles(this.ownerDocument, { nonce: this.nonce });
      }
      this.style.display = this.hasAttribute("block") && this.getAttribute("text") !== "icon" ? "block" : "inline-block";
      this.render();
    }

    attributeChangedCallback(): void {
      if (this.isConnected) this.render();
    }

    private render(): void {
      const o = normalise({
        theme: this.getAttribute("theme") as SignInButtonTheme,
        shape: this.getAttribute("shape") as SignInButtonShape,
        size: this.getAttribute("size") as SignInButtonSize,
        text: this.getAttribute("text") as SignInButtonText,
        block: this.hasAttribute("block"),
      });
      const href = this.getAttribute("href");
      const disabled = this.hasAttribute("disabled");
      const current = this.firstElementChild;
      const wanted = href !== null ? "A" : "BUTTON";
      let el: HTMLElement;
      if (current && current.tagName === wanted) el = current as HTMLElement;
      else {
        el = this.ownerDocument.createElement(wanted === "A" ? "a" : "button");
        if (el instanceof HTMLButtonElement) el.type = "button";
        if (el instanceof HTMLAnchorElement) el.addEventListener("click", blockDisabledClick, true);
        this.replaceChildren(el);
      }
      if (el instanceof HTMLAnchorElement) {
        setLink(el, href ?? "", disabled);
      } else if (el instanceof HTMLButtonElement) {
        el.disabled = disabled;
      }
      paint(el, o);
    }
  }

  reg.define(name, OneSignInButtonElement);
}
