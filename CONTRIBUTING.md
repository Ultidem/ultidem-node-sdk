# Contributing

Use Node.js 22.13 or later. Run `npm ci` in a checkout. The prepare script builds the SDK. Published ESM imports work without a build.

Start with a failing test in tests/. Use fixed clocks, injected transports and synthetic evidence. Run `npm run lint`, `npm run typecheck`, `npm test` and `npm run pack:check`. Run `npm run test:browser` with Playwright Chromium installed for browser changes. The packaging check typechecks and runs every fenced documentation example in an installed consumer.

Keep public entry points explicit and document exported types and functions. Preserve signed bytes, schemes, pinned rules, reason meanings and fixture files. Explain any compatibility impact, affected consumers and migration steps in the pull request. Record user-visible changes under Unreleased. Follow semantic versioning. Breaking changes require a new major version.

For native changes, use clang with wasm32 and wasm-ld. Set `CC` to choose the compiler. The pinned build uses NDK r27c clang 18.0.2. Run `npm run build:hqc`, `npm run test:kat-native` and `npm run test:ct` with Valgrind. Check changes to embedded bytes separately.

Report sensitive problems through [the security process](SECURITY.md).

## Browser tests

After installing development dependencies and building, run
`node_modules/.bin/playwright-core install --with-deps --only-shell chromium`
once on a clean Linux runner, then `npm run test:browser`. The tests serve
the built modules and provider pages from local fixtures intercepted by
Playwright. CI includes this suite on Node 24.
