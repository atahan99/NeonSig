# 2. Host on Cloudflare Workers static assets

Status: accepted

## Context

The site went online in September 2026 with its deploy configuration kept outside the repository, so the setup couldn't be reviewed or repeated from a clone. The commit from that time names Cloudflare Pages as the host. The configuration committed in October deploys to Workers.

NeonSig needs custom response headers and a custom domain. It has no server code.

## Decision

Deploy with Wrangler to Workers static assets, with the configuration in `wrangler.jsonc`. Set headers in `_headers`, and use `.assetsignore` to block every file that isn't explicitly listed. Turn off the `workers.dev` address and preview URLs so the custom domain is the only public address.

## Alternatives

- Cloudflare Pages would also work, since it supports `_headers` and Wrangler deploys.
- GitHub Pages doesn't support custom response headers. A CSP can go in a `<meta>` tag, but `frame-ancestors` is ignored there, and COOP, CORP and Permissions-Policy can't be set that way.

## Consequences

- Routing, headers and the list of published files are reviewed in pull requests and covered by tests.
- A new public file must be added to `.assetsignore`. Forgetting it fails `page.test.js` if the page loads the file through `src` or `href`.
- Zone settings such as HSTS and JavaScript Detections are still changed in the Cloudflare dashboard. Nothing in the repository checks them. JavaScript Detections is on, and adds an inline script that the CSP doesn't allow to run.
- Deploys are run by hand, so the repository holds no Cloudflare credentials. The live site can fall behind `main` until someone deploys.
