import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { after, before, test } from "node:test";
import { chromium } from "playwright-core";

const guard = { timeout: 60_000 };
let browser;

before(async () => {
  browser = await chromium.launch({
    ...guard,
    ignoreDefaultArgs: ["--disable-back-forward-cache"],
    args: ["--host-resolver-rules=MAP * ~NOTFOUND", "--disable-background-networking"],
  });
});
after(async () => browser?.close());

const home = "https://app.invalid/";
const provider = "https://issuer.invalid/";
async function load(t, extraPolicy = "") {
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, reducedMotion: "reduce" });
  page.setDefaultTimeout(guard.timeout);
  t.after(() => page.close());
  await page.clock.install({ time: new Date("2026-01-01T00:00:00Z") });
  await page.clock.pauseAt(new Date("2026-01-01T00:01:00Z"));
  await page.route("**/*", async route => {
    const url = route.request().url();
    if (url === home) return route.fulfill({
      contentType: "text/html",
      headers: { "Content-Security-Policy": "style-src 'nonce-YWJjZA=='" + extraPolicy },
      body: `<!doctype html><body>
        <one-signin-button nonce="YWJjZA==" disabled href="#disabled"></one-signin-button>
        <one-signin-button transition="portal" issuer="${provider}" href="${provider}"></one-signin-button>
        <script type="module">
          import { defineSignInButtonElement } from "/button/index.js";
          defineSignInButtonElement();
        </script>`,
    });
    if (url === provider || url === home + "callback") return route.fulfill({ contentType: "text/html", body: "<p>Ready</p>" });
    const path = new URL(url).pathname;
    if (/^\/(button|extension)\/[a-z-]+\.js$/.test(path)) {
      return route.fulfill({ contentType: "text/javascript", body: await readFile("dist" + path) });
    }
    return route.abort();
  });
  await page.goto(home);
  return page;
}

test("hidden CSP nonce installs styles and disabled links skip keyboard activation", guard, async t => {
  const page = await load(t);
  assert.deepEqual(await page.evaluate(() => {
    const host = document.querySelector("one-signin-button");
    return [host.getAttribute("nonce"), document.querySelector("style").nonce, getComputedStyle(host.firstElementChild).display];
  }), ["", "YWJjZA==", "inline-flex"]);
  await page.keyboard.press("Tab");
  assert.equal(await page.evaluate(() => document.activeElement.href), provider);
  await page.evaluate(() => document.querySelector("a").click());
  assert.equal(page.url(), home);
  await page.evaluate(() => document.querySelector("one-signin-button").removeAttribute("disabled"));
  assert.equal(await page.locator("a").first().getAttribute("href"), "#disabled");
});

async function open(page) {
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  const frame = page.frame({ url: provider }) ?? await page.waitForEvent("framenavigated", f => f.url() === provider);
  await page.clock.runFor(250);
  assert.equal(await page.evaluate(() => document.body.inert), true);
  return frame;
}

test("opens with Trusted Types enforced", guard, async t => {
  const page = await load(t, "; require-trusted-types-for 'script'");
  await page.evaluate(() => document.querySelector("one-signin-button[transition] a").click());
  assert.equal(await page.locator("iframe").count(), 1);
  assert.equal(await page.locator("[aria-label='Close sign-in'] svg").count(), 1);
});

test("close restores focus to the keyboard initiator", guard, async t => {
  const page = await load(t);
  await open(page);
  await page.evaluate(() => document.querySelector("[aria-label='Close sign-in']").focus());
  await page.keyboard.press("Enter");
  await page.clock.runFor(200);
  assert.equal(await page.evaluate(() => document.activeElement.href), provider);
  assert.equal(await page.locator("iframe").count(), 0);
});

test("history return restores an interactive page after the provider redirects", guard, async t => {
  const page = await load(t);
  const frame = await open(page);
  await page.evaluate(() => {
    window.addEventListener("pagehide", () => {
      // Record the old document's state even if Chromium reloads it on Back.
      sessionStorage.setItem("restored", String(!document.body.inert &&
        !document.documentElement.style.overflow && !document.querySelector("iframe")));
    });
  });
  await frame.evaluate(redirectTo => parent.postMessage({ type: "one:portal:redirect", redirectTo }, "*"), home + "callback");
  await page.waitForURL(home + "callback");
  assert.equal(await page.evaluate(() => sessionStorage.getItem("restored")), "true");
  await page.goBack();
  assert.equal(page.url(), home);
  assert.deepEqual(await page.evaluate(() => [
    document.body.inert, document.documentElement.style.overflow, document.querySelector("iframe"),
  ]), [false, "", null]);
});

test("same-window messaging ignores the echo and malformed replies", guard, async t => {
  const page = await load(t);
  assert.equal(await page.evaluate(async () => {
    const { getExtensionInfo } = await import("/extension/index.js");
    window.addEventListener("message", ({ data }) => {
      if (data.type !== "ULTIDEM_EXTENSION_GET_INFO") return;
      const reply = { type: "ULTIDEM_EXTENSION_INFO", requestId: data.requestId };
      window.postMessage({ ...reply, payload: {} }, location.origin);
      window.postMessage({ ...reply, payload: { name: "One", version: "1", manifestVersion: 3 } }, location.origin);
    });
    return (await getExtensionInfo()).name;
  }), "One");
});
