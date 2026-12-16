# 1. No framework, build step or runtime dependencies

Status: accepted

## Context

NeonSig asks people to trust it with files they are already suspicious of. The easier it is to check what the page does, the better that trust is founded. The interface is one page, and the detection engine is a few hundred lines that work on byte arrays.

## Decision

Write plain HTML, CSS and JavaScript, and serve the files exactly as they are in the repository. Load `detect.js` as a classic script that also exports through CommonJS, so the same file runs in the browser, from disk, and under `node --test`.

Wrangler is a development dependency, used only to deploy.

## Alternatives

- TypeScript with a bundler such as Vite would add type checking and minification. The served code would no longer match the source, and the build tools would become part of what a reader has to trust.
- ES modules without a bundler would give each file its own scope. Browsers refuse to load modules from `file://`, so opening `index.html` from disk would stop working.

## Consequences

- The served scripts and styles can be compared with the repository byte for byte. The HTML also carries a script that Cloudflare adds.
- No third-party code runs in the page.
- There is no type checking, and the code is served unminified.
- The scripts share one global scope, so a duplicate top-level name breaks the page. `page.test.js` loads `detect.js` and `app.js` together to catch that.
- If the interface outgrows one page, this decision should be revisited.
