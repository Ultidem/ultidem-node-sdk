// @vitest-environment happy-dom
// @vitest-environment-options {"settings":{"navigation":{"disableMainFrameNavigation":true}}}
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  SIGN_IN_BUTTON_CSS,
  createSignInButton,
  defineSignInButtonElement,
  installSignInButtonStyles,
  playSignInHandoff,
} from "../src/button/index.js";
import { SIGN_IN_HANDOFF_GROUND } from "../src/button/handoff.js";

afterEach(() => {
  document.head.innerHTML = "";
  document.body.innerHTML = "";
});

describe("@ultidem/sdk/button in a page", () => {
  it("installs the stylesheet once, with a nonce when given", () => {
    installSignInButtonStyles(document, { nonce: "n0nce" });
    installSignInButtonStyles(document);
    const styles = document.querySelectorAll("style#one-signin-styles");
    expect(styles).toHaveLength(1);
    expect(styles[0]?.textContent).toBe(SIGN_IN_BUTTON_CSS);
    expect((styles[0] as HTMLStyleElement).nonce).toBe("n0nce");
  });

  it("builds a link with the ring and the words", () => {
    const a = createSignInButton({ href: "/login", theme: "dark", size: "large" });
    expect(a.tagName).toBe("A");
    expect(a.getAttribute("href")).toBe("/login");
    expect(a.className).toBe("one-signin one-signin--dark one-signin--large");
    expect(a.querySelector(".one-signin__mark")?.getAttribute("aria-hidden")).toBe("true");
    expect(a.textContent).toBe("Sign in with One");
  });

  it("builds a button that calls back, and can be disabled", () => {
    const onClick = vi.fn();
    const b = createSignInButton({ onClick, text: "continue" }) as HTMLButtonElement;
    expect(b.tagName).toBe("BUTTON");
    expect(b.type).toBe("button");
    b.click();
    expect(onClick).toHaveBeenCalledTimes(1);
    expect(b.textContent).toBe("Continue with One");
    expect((createSignInButton({ disabled: true }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("the ring alone carries its words as a label", () => {
    const b = createSignInButton({ text: "icon" });
    expect(b.getAttribute("aria-label")).toBe("Sign in with One");
    expect(b.textContent).toBe("");
  });

  describe("<one-signin-button>", () => {
    defineSignInButtonElement();

    it("renders a link from its attributes and installs the styles", () => {
      document.body.innerHTML = '<one-signin-button href="/login" theme="dark" shape="rect"></one-signin-button>';
      const a = document.querySelector("one-signin-button > a");
      expect(a?.getAttribute("href")).toBe("/login");
      expect(a?.className).toBe("one-signin one-signin--dark one-signin--rect");
      expect(a?.textContent).toBe("Sign in with One");
      expect(document.getElementById("one-signin-styles")).not.toBeNull();
    });

    it("uses the nonce property and restores a disabled link when enabled", () => {
      const host = document.createElement("one-signin-button");
      host.setAttribute("href", "#go");
      host.setAttribute("disabled", "");
      Object.defineProperty(host, "nonce", { value: "hidden" });
      document.body.append(host);
      expect(document.querySelector("style")?.nonce).toBe("hidden");
      const link = host.querySelector("a")!;
      const click = vi.fn();
      host.addEventListener("click", click);
      link.click();
      expect(click).not.toHaveBeenCalled();
      expect(link.hasAttribute("href")).toBe(false);
      host.removeAttribute("disabled");
      expect(link.getAttribute("href")).toBe("#go");
      expect(link.hasAttribute("aria-disabled")).toBe(false);
    });

    it("follows attribute changes, and becomes a button without href", () => {
      document.body.innerHTML = '<one-signin-button href="/login"></one-signin-button>';
      const host = document.querySelector("one-signin-button")!;
      host.setAttribute("text", "signup");
      expect(host.textContent).toBe("Sign up with One");
      host.removeAttribute("href");
      const b = host.firstElementChild as HTMLButtonElement;
      expect(b.tagName).toBe("BUTTON");
      expect(b.type).toBe("button");
      host.setAttribute("disabled", "");
      expect((host.firstElementChild as HTMLButtonElement).disabled).toBe(true);
    });

    it("leaves the page's styles alone with styles=none", () => {
      document.body.innerHTML = '<one-signin-button styles="none" href="/login"></one-signin-button>';
      expect(document.getElementById("one-signin-styles")).toBeNull();
    });

    it("can be defined twice without throwing", () => {
      expect(() => defineSignInButtonElement()).not.toThrow();
    });
  });

  describe("the handoff to the sign-in page", () => {
    const animate = vi.fn(() => ({}) as Animation);
    let reduce = false;
    const original = { animate: Element.prototype.animate, matchMedia: window.matchMedia };

    beforeEach(() => {
      vi.useFakeTimers();
      animate.mockClear();
      reduce = false;
      Element.prototype.animate = animate as unknown as Element["animate"];
      window.matchMedia = ((q: string) => ({ matches: reduce && q.includes("reduce") })) as unknown as typeof window.matchMedia;
    });
    afterEach(() => { vi.useRealTimers(); });
    afterAll(() => {
      Element.prototype.animate = original.animate;
      window.matchMedia = original.matchMedia;
    });

    const cover = (): HTMLElement | null => document.getElementById("one-signin-handoff");
    const settle = (): Promise<void> => vi.advanceTimersByTimeAsync(0).then(() => undefined);
    const click = (el: Element, init: MouseEventInit = {}): MouseEvent => {
      const e = new MouseEvent("click", { bubbles: true, cancelable: true, button: 0, ...init });
      el.dispatchEvent(e);
      return e;
    };
    const link = (opts: Parameters<typeof createSignInButton>[0] = {}): HTMLElement => {
      const a = createSignInButton({ href: "#signin", ...opts });
      document.body.append(a);
      return a;
    };

    it("covers the page with the sign-in ground, and follows the link once it has", async () => {
      const e = click(link());
      // Held: the link is followed by the handoff, once the ground has grown.
      expect(e.defaultPrevented).toBe(true);
      await settle();
      const c = cover();
      expect(c).not.toBeNull();
      expect(c?.style.background).toContain(SIGN_IN_HANDOFF_GROUND.slice(1));
      expect(c?.getAttribute("aria-hidden")).toBe("true");
      // The ground alone: nothing travels to the middle of the page.
      expect(c?.firstElementChild).toBeNull();
      expect(animate).toHaveBeenCalledTimes(1);
    });

    it("plays nothing for a click that opens elsewhere", async () => {
      for (const init of [{ ctrlKey: true }, { metaKey: true }, { shiftKey: true }, { button: 1 }]) {
        click(link(), init);
      }
      const blank = link();
      blank.setAttribute("target", "_blank");
      click(blank);
      await settle();
      expect(cover()).toBeNull();
    });

    it("plays nothing when the page cancels the click", async () => {
      document.body.addEventListener("click", (e) => e.preventDefault(), { once: true });
      click(link());
      await settle();
      expect(cover()).toBeNull();
      // ...even a listener on the window, registered before the button was clicked.
      const cancel = (e: Event): void => e.preventDefault();
      window.addEventListener("click", cancel);
      click(link());
      await settle();
      window.removeEventListener("click", cancel);
      expect(cover()).toBeNull();
    });

    it("waits for the dark to fill the screen, then follows the link", async () => {
      vi.useFakeTimers();
      try {
        const before = window.location.href;
        const e = click(link({ href: "#held" }));
        expect(e.defaultPrevented).toBe(true);
        vi.advanceTimersByTime(650);
        expect(window.location.hash).not.toBe("#held");
        vi.advanceTimersByTime(100);
        expect(window.location.hash).toBe("#held");
        window.location.href = before;
      } finally {
        vi.useRealTimers();
      }
    });

    it("does not hold a click it does not animate: reduced motion follows at once", async () => {
      reduce = true;
      const e = click(link());
      expect(e.defaultPrevented).toBe(false);
      await settle();
      expect(cover()).toBeNull();
    });

    it("plays nothing with transition none, a disabled link, or reduced motion", async () => {
      click(link({ transition: "none" }));
      click(link({ disabled: true }));
      reduce = true;
      click(link());
      await settle();
      expect(cover()).toBeNull();
    });

    it("comes off when the page returns from the back/forward cache", async () => {
      click(link());
      await settle();
      expect(cover()).not.toBeNull();
      window.dispatchEvent(Object.assign(new Event("pageshow"), { persisted: true }));
      expect(cover()).toBeNull();
    });

    it("plays once, and on demand for a button that navigates itself", () => {
      const b = createSignInButton();
      document.body.append(b);
      expect(playSignInHandoff(b)).toBe(true);
      expect(playSignInHandoff(b)).toBe(false);
      expect(document.querySelectorAll("#one-signin-handoff")).toHaveLength(1);
    });

    it("the element hands off, unless transition=none", async () => {
      defineSignInButtonElement();
      document.body.innerHTML = '<one-signin-button href="#a" transition="none"></one-signin-button>';
      click(document.querySelector("one-signin-button a")!);
      await settle();
      expect(cover()).toBeNull();
      document.querySelector("one-signin-button")!.removeAttribute("transition");
      click(document.querySelector("one-signin-button a")!);
      await settle();
      expect(cover()).not.toBeNull();
    });
  });
});

it.each(["none", "portal", "handoff"] as const)("blocks disabled %s links", (transition) => {
  const onClick = vi.fn();
  const link = createSignInButton({ href: "#bad", disabled: true, transition, onClick });
  document.body.append(link);
  link.click();
  expect(onClick).not.toHaveBeenCalled();
  expect(link.hasAttribute("href")).toBe(false);
});
