# NeonSig

[![test](https://github.com/atahan99/NeonSig/actions/workflows/test.yml/badge.svg)](https://github.com/atahan99/NeonSig/actions/workflows/test.yml)

NeonSig tells you what a file really is. It reads the first bytes in your browser, works out the format, and flags names that lie about it.

It is a static site on Cloudflare Workers, written in plain HTML, CSS and JavaScript with no framework or build step. A strict Content-Security-Policy is checked in CI, and GitHub Actions tests and deploys every change to `main`.

**Live demo: [neonsig.cybrsmr.xyz](https://neonsig.cybrsmr.xyz)**

<p align="center">
  <img src="screenshots/results.png" alt="Two mismatches in NeonSig: an executable whose name hides a right-to-left override character, and a PDF named holiday-photo.png with the expected PNG bytes shown above the PDF bytes that were found" width="720" />
</p>

## The problem

Extensions and MIME types are labels anyone can change. Rename `invoice.exe` to `invoice.pdf` and any upload filter or file picker that trusts the label will accept it.

The first bytes usually give the format away: a PDF starts with `%PDF-`, a PNG with `89 50 4E 47`, a Windows executable with `MZ`. NeonSig compares those bytes with the name.

## What it does

- Identifies more than 40 formats, including the ones that share a container. It can tell a Word document from a plain ZIP, or a Java class from a macOS universal binary that starts with the same four bytes.
- Catches names built to deceive: double extensions (`invoice.pdf.exe`), a trailing dot that Windows ignores (`invoice.pdf.exe.`), and hidden characters. `invoice[U+202E]fdp.exe` displays as `invoiceexe.pdf` in many file managers.
- Warns when a program or script is named like a document or image.
- Shows its evidence. A mismatch lists the bytes the extension promises next to the bytes found, and every result has a hex dump of the first 128 bytes.
- Reads only the first 16 KB of each file, so a large video scans as fast as a text note.
- Copies the results as a JSON report.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| Match | The extension is valid for the detected format. Any text extension (`.txt`, `.py`, `.yaml`) matches any text content. |
| Mismatch | The bytes identify a format the extension doesn't belong to, or the name itself is deceptive. |
| Ambiguous | The name can't be confirmed or ruled out. It may have no extension, one NeonSig doesn't know (`.dng`), or one that both text and binary files use (`.out`, `.pub`). |
| Unknown | Nothing matched. The file may be empty, encrypted, damaged or unsupported. |

A compiled program under an unfamiliar extension is still a mismatch, because that is the dangerous case. Only extensions programs honestly use, such as `.cpl` and `.efi`, are treated as ambiguous.

## Security and privacy

Scanning happens in the page. There is no backend, upload endpoint or analytics, and NeonSig never runs or renders the files it reads.

The headers in [`_headers`](_headers) limit what the page could do if a bug let someone inject code:

- The CSP starts from `default-src 'none'`. Scripts, styles and images load only from the site itself, and inline code is blocked.
- `connect-src 'none'` blocks fetch, XHR, WebSocket and beacon requests.
- `require-trusted-types-for 'script'` with `trusted-types 'none'` makes supporting browsers reject any attempt to write an HTML string into the page. Results are built as DOM nodes, so a hostile file name is only ever text.
- Framing and form submission are blocked, COOP and CORP are set to `same-origin`, and camera, microphone, location and similar APIs are off.

These headers have limits. A CSP doesn't stop a script from navigating to another page with data in the URL, and it comes from the same deployment as the code, so it can't protect you from a malicious release. To verify a release, compare the served files with this repository.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## How it works

```mermaid
flowchart LR
    A[File] --> B[Read first 16 KB]
    B --> C{Known signature?}
    C -- yes --> D[Look inside containers<br/>ZIP, ISO-BMFF, RIFF, EBML, PE, CAFEBABE]
    C -- no --> E[Text heuristics<br/>scripts, SVG, HTML, XML, JSON, CSV, Markdown]
    D --> F[Check the name]
    E --> F
    F --> G[Verdict and evidence]
```

1. [`detect.js`](detect.js) holds a table of signatures: hex patterns, an offset, accepted extensions and a confidence level. The most confident match wins, then the longest pattern.
2. Containers get a second look. For a ZIP, NeonSig walks the entry headers inside the 16 KB window, and finding `word/document.xml` makes it a Word document.
3. If no signature matches and the bytes are valid text, simple heuristics pick a text format.
4. The name is checked for tricks first, then its extension is compared with the detected type.

[`app.js`](app.js) renders the results, and [`theme.js`](theme.js) applies a saved light theme before the page paints.

### Supported formats

| Category | Formats |
| --- | --- |
| Images | PNG, JPEG, GIF, WebP, BMP, TIFF, ICO, CUR, SVG, AVIF, HEIC/HEIF |
| Documents | PDF, RTF, legacy Office (OLE/CFB), DOCX, XLSX, PPTX, ODT, ODS, ODP, EPUB |
| Archives | ZIP, JAR, APK, RAR 4/5, 7z, GZIP, BZIP2, XZ, TAR |
| Audio | MP3, WAV, FLAC, OGG, MIDI, M4A |
| Video | MP4, MOV, 3GP, AVI, MKV, WebM, MPEG |
| Executables | Windows PE (EXE/DLL), ELF, Mach-O, Java class, WebAssembly |
| Fonts | WOFF, WOFF2, TTF, OTF |
| Text | scripts with a shebang line, JSON, XML, HTML, CSV, Markdown, plain text |
| Other | SQLite |

## Limitations

NeonSig identifies file types. It does not scan for malware, and a match does not mean a file is safe.

- A second format hidden past the first 16 KB, such as a ZIP appended to a JPEG, goes unnoticed. The file is reported as its first format.
- Signatures shorter than 5 bytes (`BM`, `MZ`, `ID3`) are ignored when the start of the file reads as text, so a note that begins with "BMW" isn't called a bitmap. A binary file that looks like text for its first 4 KB can be missed the same way.
- Text must be UTF-8, or UTF-16 with a byte order mark. Older encodings such as Windows-1252 usually come back as Unknown once they contain an accented character.
- Text formats are recognised by their content and can be mislabelled. A wrong text label doesn't change the verdict, because text extensions are interchangeable.

## Run it locally

```bash
git clone https://github.com/atahan99/NeonSig.git
```

Open `index.html` in a browser. Scanning works from disk, but the security headers don't apply there. To run the site with its headers, you need Node 22.19 or newer for Wrangler:

```bash
npm ci
```

```bash
npx wrangler dev
```

## Tests

The tests need Node 20 or newer and no installed packages:

```bash
node --test
```

[`detect.test.js`](test/detect.test.js) builds a small byte sample for each case and checks the detected type and verdict, including regression cases for past wrong answers.

[`page.test.js`](test/page.test.js) guards the security setup. It fails if the CSP is loosened, if inline code or a third-party resource appears in the page, if a script uses a network or HTML-writing API, or if the page loads a file that isn't on the deploy list.

CI runs both on Node 20, 22 and 24 for every pull request.

## Deploy

A push to `main` runs [`deploy.yml`](.github/workflows/deploy.yml):

1. Run the tests.
2. Deploy with Wrangler, pinned in `package-lock.json`.
3. Fetch the live page and fail if its status, CSP or HTML differs from the repository.

[`.assetsignore`](.assetsignore) blocks every file from upload except the ones it lists, so tests, docs and config are never published.

The workflow needs a GitHub environment named `production` with two secrets, `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`. JavaScript Detections must be off for the Cloudflare zone, because it injects a script into the page and step 3 rejects that.

To undo a bad release, revert the commit on `main` so the site and the repository stay in step. If that is too slow, roll back straight away and revert afterwards:

```bash
npx wrangler rollback
```

## Design decisions

- [No framework, build step or runtime dependencies](docs/adr/0001-no-build-step.md)
- [Hosting on Cloudflare Workers static assets](docs/adr/0002-workers-static-assets.md)

Notable changes are in the [changelog](CHANGELOG.md).

## Adding a format

Add an entry to `SIGNATURES` in `detect.js`, and a sample to `test/detect.test.js`:

```js
{ id: "png", label: "PNG image", mime: "image/png", extensions: ["png"],
  patterns: ["89 50 4E 47 0D 0A 1A 0A"], offset: 0, confidence: "high",
  notes: "PNG 8-byte signature." },
```

If the format lives inside a container, extend the matching function instead (`refineZip`, `refineIsoBmff`, `refineRiff`).

## License

[MIT](LICENSE) © atahan99
