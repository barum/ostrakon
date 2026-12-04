# ostrakon logos

A flat SVG logo set for the ostrakon monorepo and its three formats, sharing one visual
system: a rounded tile carrying a per-format glyph — small independent pieces that compose
into a whole, which is exactly the project's architecture, and a nod to the lattice motif of
post-quantum cryptography. The tile motif predates the 2026-12-04 rename (TESS-00039); *ostrakon*
(Greek ὄστρακον) is a potsherd used as a durable writing surface and ballot — a small,
self-contained record, which fits the project's formats equally well.

> **Raster exports are stale.** The SVGs were renamed and their text now reads "ostrakon" (the
> wordmark `viewBox` was widened from 560 to 620 for the longer word), but the PNGs under `png/`
> were only renamed: they still show the pre-rename wordmark until re-rendered with `rsvg-convert`
> (not available on the machine that made the rename).

## Files

| File | Use | Glyph | Accent |
|------|-----|-------|--------|
| `ostrakon.svg` | umbrella / project front door | 2×2 mosaic — the three glyphs + a keystone core | multi |
| `ostrakon-id.svg` | OstrakonID | sorted records (identity, time-sortable) | `#2563EB` blue |
| `ostrakon-hash.svg` | OstrakonHash | `#` (content hash / integrity) | `#0D9488` teal |
| `ostrakon-seal.svg` | OstrakonSeal | padlock (encryption / confidentiality) | `#7C3AED` violet |

Ink / keystone: `#0F172A`. Glyph / paper: `#F8FAFC`. All drawn on a 128×128 grid; scalable to any size.

### Wordmark, social card & raster exports

| File | Use |
|------|-----|
| `ostrakon-wordmark.svg` | horizontal lockup (mosaic + "ostrakon"), **for light backgrounds** |
| `ostrakon-wordmark-dark.svg` | same, for **dark backgrounds** (brightened tiles, light text) |
| `ostrakon-social.svg` | 1280×640 social-preview / OG card (set under GitHub → Settings → Social preview) |
| `png/ostrakon-512.png`, `png/ostrakon-{id,hash,seal}-512.png` | 512×512 raster of each mark (used on the whitepaper title pages via `\includegraphics`) |
| `png/ostrakon-wordmark.png`, `png/ostrakon-wordmark-dark.png` | 1120-wide raster wordmark |
| `png/ostrakon-social-1280x640.png` | rendered social card |
| `png/favicon-32.png`, `png/favicon-16.png` | favicons (umbrella mark) |

Theme-safe wordmark in Markdown (auto-swaps light/dark on GitHub):

```html
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo/ostrakon-wordmark-dark.svg">
  <img src="assets/logo/ostrakon-wordmark.svg" width="440" alt="ostrakon">
</picture>
```

All PNGs are rendered from the SVGs with `rsvg-convert` (the SVGs are the source of truth — re-render after any edit).

## Usage

In Markdown: `<img src="assets/logo/ostrakon.svg" width="120" alt="Ostrakon">`.

Rasterize when a PNG is needed:

```bash
rsvg-convert -w 512 -h 512 assets/logo/ostrakon.svg -o ostrakon-512.png
# or: inkscape assets/logo/ostrakon.svg -w 512 -o ostrakon-512.png
```
