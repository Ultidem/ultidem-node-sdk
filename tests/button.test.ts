import { describe, expect, it } from "vitest";
import {
  SIGN_IN_BUTTON_CSS,
  SIGN_IN_BUTTON_LABELS,
  signInButtonClass,
  signInButtonHtml,
  signInButtonLabel,
  type SignInButtonOptions,
} from "../src/button/index.js";

const ALL: SignInButtonOptions[] = [];
for (const theme of ["light", "dark"] as const)
  for (const shape of ["pill", "rect"] as const)
    for (const size of ["small", "medium", "large"] as const)
      for (const text of ["signin", "signup", "continue", "icon"] as const)
        for (const block of [false, true]) ALL.push({ theme, shape, size, text, block });

describe("@ultidem/sdk/button (no DOM)", () => {
  it("imports on a server without touching the DOM", () => {
    expect(typeof globalThis.document).toBe("undefined");
    expect(SIGN_IN_BUTTON_CSS).toContain(".one-signin {");
  });

  it("names only classes the stylesheet defines", () => {
    for (const o of ALL) {
      for (const cls of signInButtonClass(o).split(" ")) expect(SIGN_IN_BUTTON_CSS, cls).toContain(`.${cls}`);
    }
    expect(SIGN_IN_BUTTON_CSS).toContain(".one-signin__mark");
  });

  it("defaults to the light medium pill that says Sign in with One", () => {
    expect(signInButtonClass()).toBe("one-signin");
    expect(signInButtonLabel()).toBe("Sign in with One");
    expect(signInButtonHtml({ href: "/login" })).toBe(
      '<a class="one-signin" href="/login"><span class="one-signin__mark" aria-hidden="true"></span>Sign in with One</a>',
    );
  });

  it("falls back to the default for a value it does not know", () => {
    const o = { theme: "purple", size: "huge", text: "Login with Ultidem" } as unknown as SignInButtonOptions;
    expect(signInButtonClass(o)).toBe("one-signin");
    expect(signInButtonLabel(o)).toBe("Sign in with One");
  });

  it("the ring alone is labelled and never full width", () => {
    const html = signInButtonHtml({ href: "/login", text: "icon", block: true });
    expect(html).toContain('aria-label="Sign in with One"');
    expect(html).toContain('class="one-signin one-signin--icon"');
    expect(html).not.toMatch(/<\/span>Sign/);
  });

  it("escapes the href", () => {
    expect(signInButtonHtml({ href: '/login?a=1&b="><script>' })).toContain(
      'href="/login?a=1&amp;b=&quot;&gt;&lt;script&gt;"',
    );
  });

  it("says One for the product and types no marks", () => {
    for (const label of Object.values(SIGN_IN_BUTTON_LABELS)) expect(label).toMatch(/^(Sign in|Sign up|Continue) with One$/);
    for (const o of ALL) expect(signInButtonHtml({ ...o, href: "/x" })).not.toMatch(/Ultidem|[→←✓✕]/);
  });
});
