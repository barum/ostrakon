# Preliminary trademark knockout search: "Ostrakon"

- **Date:** 2026-12-05 (all checks run on this date, between about 08:45 and 09:10 UTC)
- **Ticket:** TESS-00085 (follow-up to owner decision D2 and task T10.0 in
  [the remediation plan](../remediation-plan-2026-12-04.md))
- **Status:** KNOCKOUT DONE. No identical mark was found in software or cryptography classes in the
  one trademark register that could be queried (USPTO). Several obstacles were found that a trademark
  attorney should assess (§4). EUIPO, TMview and the WIPO Global Brand Database could not be queried
  from this machine (§2.2). **A full clearance search is still outstanding.**
- **Names searched:** `Ostrakon`, and the product names built on it: `OstrakonID`, `OstrakonHash`,
  `OstrakonSeal`, `OstrakonMark` and the package names `ostrakon-id`, `ostrakon-hash`,
  `ostrakon-seal`, `ostrakon-mark`, `ostrakon-common`. The spelling variants `Ostracon`, `Ostraka`,
  `Ostraca` and `Ostrakos`, and the prefix `Ostra*`, were searched as well.
- **Classes of interest:** Nice class 9 (downloadable software, software libraries) and class 42
  (software design, development and SaaS, including security and cryptography services).

> **This is not legal advice.** It is a preliminary knockout search done by an automated agent from
> public sources, to find obvious conflicts early. It is not a clearance opinion. It does not cover
> unregistered rights, company names or common-law use in any depth, and it does not cover every
> register. **A full clearance search by a trademark attorney is still needed** before the name is
> registered, used commercially, or used for a first tag, a registry publication or a C2SP
> submission. Nothing was registered, filed or reserved as part of this search.

## 1. Summary of findings

| # | Finding | Where | Classes / field | Why it matters |
|---|---------|-------|-----------------|----------------|
| F1 | **OSTRACON**, US Reg. 6891914 (serial 90600557), LINE Corporation, now LY Corporation (Japan). Live, registered 2022-11-08. | USPTO | **9 and 42**: software for virtual-currency transactions | Sounds identical to "Ostrakon" and sits in both classes of interest. The goods are limited to virtual-currency software. The mark is the name of LINE's blockchain consensus engine ([Finschia/ostracon](https://github.com/Finschia/ostracon)). **Highest trademark risk found.** |
| F2 | **OSTRAKON**, US Reg. 8086230 (serial 99199008), an individual in China. Live, registered 2025-12-30. | USPTO | 20: furniture | Identical word. Unrelated goods, so conflict is unlikely. It does show the word is registrable and already held by someone else. |
| F3 | **OSTRA**, US Regs. 5881108 (class 9) and 5881109 (class 42), Ostra Cybersecurity, Inc. Both live. | USPTO | **9 and 42**: cybersecurity software and SaaS | Shares the first five letters, in the same security field. Different word and sound, so the risk is lower than F1. Counsel should still consider it. |
| F4 | **Ostrakon Software GmbH**, Tübingen, Germany (HRB 724599 Stuttgart, founded 2007). Domain `ostrakon.org` since 2001. GitHub organisation `ostrakon` since 2011 (empty). | Web, RDAP, GitHub | Software development and operation for academic institutions | An existing software company with the identical name. No registered mark was found in the sources reachable here. Under German law a company name can be protected without registration, so counsel should assess this one in particular. |
| F5 | **`PapaDanielVi/ostrakon`**: a Go CLI for encrypting secrets on the client (Argon2id + AES-256-GCM). MIT licence, created 2026-05-24, Go module `github.com/PapaDanielVi/ostrakon`, Homebrew tap formula `ostrakon`. | GitHub, pkg.go.dev | Encryption software | **The closest functional overlap**: an encryption tool with the identical name, in the same language ecosystem as one of our ports. No registered mark was found. Users may confuse the two, and the owner could claim common-law rights. |
| F6 | **`ostrakon-app`**: self-hosted event and counter tracking (AGPL-3.0), with a CLI `ostra` and a Claude Code plugin. GitHub organisation created 2026-11-24, website `ostrakon.dev` registered the same day. | GitHub, RDAP | Software / SaaS (class 42 territory) | Identical name for an active software product. No registered mark was found. |
| F7 | **Ostrakon-VL**: a multimodal LLM for food-service and retail (arXiv 2601.21342, January 2026). Weights on Hugging Face as `Ostrakon/Ostrakon-VL-8B`. | GitHub, web | AI models | Identical name in software and AI, though a different field. |
| F8 | Other GitHub repositories named `ostrakon`: a Telegram anti-spam voting bot, a Zcash privacy workbench, a Markdown viewer, a QQ moderation bot, a Pebble app, a Claude Code mod, a game and others. All are small (5 stars or fewer). | GitHub | Various | The word is in common use for "voting" and "notes" projects. This dilutes the name and makes a strong distinctiveness claim harder. |
| F9 | Package registries: **no** `ostrakon*` package on PyPI, npm or crates.io, and nothing on Maven Central. | Registries | — | All the package names we plan to use are free today (§3.2). |
| F10 | Domains: `ostrakon.com`, `.org`, `.net`, `.dev`, `.app`, `.io` and `.eu` are all taken. `.org` belongs to F4, `.dev` to F6, and `.app` hosts an unrelated "political race intelligence" site. | RDAP, DNS | — | We cannot get a matching domain. The project lives at `github.com/barum/ostrakon`. |

**Overall (preliminary, not legal advice):** "Ostrakon" is **not clear**. No identical mark is
registered in classes 9 or 42 in the US. However, a phonetically identical US mark covers both classes
(F1), an established software company carries the name in Germany (F4), and an encryption tool with
the same name is active (F5). Whether these block our use is a question for counsel. The answer
depends on how the name will be used: a non-commercial open-source project name carries much less
exposure than a registered or commercial brand.

## 2. Trademark registers

### 2.1 USPTO (checked)

- **Source:** USPTO Trademark Search (<https://tmsearch.uspto.gov/>), queried through its public
  search backend (`POST https://tmsearch.uspto.gov/prod-v1-0-0/tmsearch`). This is the same index the
  web UI uses (`tmsearch-index-v2`). Live and dead records were both included.
- **Date:** 2026-12-05.

| Query (fields `wordmark`, `wordmarkPseudoText`) | Hits | Result |
|-------------------------------------------------|------|--------|
| `ostrakon` (also across goods/services and owner fields) | 1 | OSTRAKON, Reg. 8086230, class 20, live (F2) |
| `ostrakon*` / `ostrako*` | 1 | same record |
| `ostrakonid`, `ostrakonseal` etc. | — | covered by `ostrakon*`; no compound marks |
| `ostracon` / `ostrac*` | 1 / 4 | OSTRACON, Reg. 6891914, classes 9 and 42, live (F1); no other live hit in 9/42 |
| `ostraka`, `ostraca`, `ostrakos` | 0 | — |
| `ostra*` (26 hits; live hits in 9/42 listed) | 26 | OSTRA (Ostra Cybersecurity) Regs. 5881108 (9) and 5881109 (42) (F3); OSTRAIL (42, sports analytics); OSTRANAUTS (9, video game); OSTRAQ (9, 42, pending application, John Thomas Sparks). OSTRAQ and OSTRAIL are not reviewed further. |

Record links (USPTO TSDR):
[90600557 OSTRACON](https://tsdr.uspto.gov/#caseNumber=90600557&caseSearchType=US_APPLICATION&caseType=DEFAULT&searchType=statusSearch),
[99199008 OSTRAKON](https://tsdr.uspto.gov/#caseNumber=99199008&caseSearchType=US_APPLICATION&caseType=DEFAULT&searchType=statusSearch),
[88032939 OSTRA (42)](https://tsdr.uspto.gov/#caseNumber=88032939&caseSearchType=US_APPLICATION&caseType=DEFAULT&searchType=statusSearch),
[88032942 OSTRA (9)](https://tsdr.uspto.gov/#caseNumber=88032942&caseSearchType=US_APPLICATION&caseType=DEFAULT&searchType=statusSearch).

F1 goods and services as recorded: class 9 covers "downloadable computer programs for use in database
management in the field of Internet communication services for virtual currency transactions;
downloadable computer programs using artificial intelligence for virtual currency transactions".
Class 42 covers programming, maintenance, development, testing and SaaS "in the field of virtual
currency transactions".

### 2.2 Not checked (unreachable or blocked)

| Source | URL | What happened |
|--------|-----|---------------|
| EUIPO eSearch plus (EU trade marks) | <https://euipo.europa.eu/eSearch/> | Connection reset and timeouts from this machine (curl and a fetch tool). **Not checked.** |
| TMview (EUIPO and national EU offices, including DPMA, plus many others) | <https://www.tmdn.org/tmview/> | Connection timed out after 60 s, three tries. **Not checked.** |
| WIPO Global Brand Database (Madrid international registrations and many national offices) | <https://branddb.wipo.int/> | The page is a JavaScript shell behind an ALTCHA proof-of-work CAPTCHA, and the API answered 403. **Not checked.** |
| DPMA register (Germany) | <https://register.dpma.de/DPMAregister/marke/einsteiger> | Interactive form only. A web search for "Ostrakon" + DPMA/EUIPO found no record. That proves nothing about the register. **Not checked.** This matters because of F4. |
| UK IPO, CNIPA, JPO, KIPO and other national offices | — | Not attempted. |
| Common-law and unregistered use beyond §3 | — | Only the sources in §3 were checked. |

A web search for "Ostrakon trademark" found only the two USPTO records above. It is listed for
completeness and is not evidence that no EU or Madrid filings exist.

## 3. Name collisions outside the trademark registers

### 3.1 GitHub (checked, 2026-12-05)

- **Query:** `gh api search/repositories -f q=ostrakon` (30 results) and `gh api search/users -f
  q=ostrakon` (6 results).
- **Accounts:** `ostrakon` (organisation, display name "Ostrakon Software GmbH", created 2011, no
  public repositories), `OstrakonSoftwareGmbH` (user, created 2015, empty), `ostrakonlabs`
  (organisation, created 2026-10-17, empty), `ostrakon-app` (organisation, 4 repositories, F6),
  `Ostrakon-VL` (organisation, F7), `ostrakon712` (user).
- **Repositories of note:**
  [PapaDanielVi/ostrakon](https://github.com/PapaDanielVi/ostrakon) (F5),
  [ostrakon-app/ostrakon](https://github.com/ostrakon-app/ostrakon) (F6),
  [Ostrakon-VL/Ostrakon-VL](https://github.com/Ostrakon-VL/Ostrakon-VL) (F7),
  [techbone/Ostrakon](https://github.com/techbone/Ostrakon) (Zcash privacy workbench),
  [vladig-kz/ostrakon](https://github.com/vladig-kz/ostrakon) (Telegram voting bot),
  [gaius-codius/ostrakon](https://github.com/gaius-codius/ostrakon) (Claude Code mod), and
  [Finschia/ostracon](https://github.com/Finschia/ostracon) (F1's product, 70 stars, last push
  2024-06-19, not archived).
- `barum/ostrakon` is this repository. The archived `barum/tessera-*` mirrors also match because
  their descriptions point here.

### 3.2 Package registries (checked, 2026-12-05)

Exact-name checks used each registry's JSON API (HTTP 404 means the name is free). Searches used each
registry's search API.

| Registry | Exact names checked | Result | Search |
|----------|---------------------|--------|--------|
| PyPI | `ostrakon`, `ostrakon-id`, `ostrakon-hash`, `ostrakon-seal`, `ostrakon-mark` (`https://pypi.org/pypi/<name>/json`) | all 404 (free) | The web search page sits behind a JavaScript challenge, so the full simple index (`https://pypi.org/simple/`, 957,956 projects) was scanned instead: no project contains `ostrak` or `ostrac` except unrelated `ostrace` and `ostracker*` |
| npm | `ostrakon`, `ostrakon-id`, `ostrakon-hash`, `ostrakon-seal`, `ostrakon-mark`, `@ostrakon/id` (`https://registry.npmjs.org/<name>`) | all 404 (free); the scope `@ostrakon` has no package | `/-/v1/search?text=ostrakon`: 0 results. Note: `ostracon` exists (an unrelated git-history tool, v0.2.0, 2026-09) |
| crates.io | `ostrakon`, `ostrakon-id`, `ostrakon-hash`, `ostrakon-seal`, `ostrakon-mark`, `ostrakon-common` (`https://crates.io/api/v1/crates/<name>`) | all 404 (free) | `/api/v1/crates?q=ostrakon`: 0 results; `ostracon` also free |
| Maven Central | — | — | `search.maven.org` `q=ostrakon`: 0 artifacts (our groupId is `io.github.barum`) |
| Go modules | — | — | [pkg.go.dev search](https://pkg.go.dev/search?q=ostrakon&m=package): 2 modules, `github.com/PapaDanielVi/ostrakon` (F5) and this repository. Go module paths are namespaced by host and owner, so no path conflict is possible. The confusion risk is about the name only. |

The plan (T10.0) still asks for a same-day re-check of these registries before anything is published.
Nothing was reserved.

### 3.3 Domains (checked, 2026-12-05, via `rdap.org` and DNS)

| Domain | Registered | Registrar | Notes |
|--------|------------|-----------|-------|
| ostrakon.com | 2002-04-09 | united-domains GmbH | Resolves; empty page |
| ostrakon.org | 2001-12-31 | IONOS SE | Ostrakon Software GmbH (F4) |
| ostrakon.net | 2000-06-20 | Hetzner Online GmbH | Resolves; empty page |
| ostrakon.de | registered (resolves; DENIC has no public RDAP via rdap.org) | — | Same IP address as ostrakon.net |
| ostrakon.dev | 2026-11-24 | CloudFlare, Inc. | `ostrakon-app` (F6) |
| ostrakon.app | 2026-10-08 | Name.com, Inc. | "Ostrakon · Political race intelligence" |
| ostrakon.io | registered (resolves; RDAP lookup failed) | — | Empty page |
| ostrakon.eu | registered (resolves) | — | Not inspected |
| ostrakon.gr | does not resolve; RDAP lookup failed | — | Status unknown |

## 4. Questions for the trademark attorney

1. Does OSTRACON (F1, LY Corporation, classes 9 and 42, limited to virtual-currency software) block
   "Ostrakon" as a name for cryptographic libraries and formats, given that the two sound the same?
2. Does Ostrakon Software GmbH (F4) have rights in Germany or the EU (company name or unregistered
   mark), and do they reach open-source cryptography libraries?
3. Do the active encryption tool `PapaDanielVi/ostrakon` (F5) and the software product `ostrakon-app`
   (F6) create common-law conflicts for an open-source, non-commercial project?
4. Run a full search of EUIPO, DPMA, the WIPO Madrid system and the national offices that §2.2 could
   not reach.
5. Should the sub-brands (`OstrakonSeal` and so on) be cleared separately, or does clearing the root
   cover them?
6. Should we file, given F8 (many small projects use the word)? Filing is the owner's call. This
   search files nothing.

## 5. What this record does and does not change

- It does not change the name. D2 (rename to Ostrakon) stands until the owner decides otherwise.
- It does not close the trademark item. The rename record, the distribution-posture record, the v2
  decision record (C2SP gate) and the go-live checklist keep "trademark search outstanding". From now
  on, that means **counsel's full clearance search**, with this knockout as its input.
- Owner-only items that remain: the full clearance search by counsel (this item) and counsel's export
  determination.

## Sources

- USPTO Trademark Search: <https://tmsearch.uspto.gov/>; TSDR records linked in §2.1
- EUIPO eSearch plus: <https://euipo.europa.eu/eSearch/> (unreachable)
- TMview: <https://www.tmdn.org/tmview/> (unreachable)
- WIPO Global Brand Database: <https://branddb.wipo.int/> (CAPTCHA, not queried)
- DPMAregister: <https://register.dpma.de/> (not queried)
- Ostrakon Software GmbH: [ostrakon.org](https://ostrakon.org/);
  [Implisense company profile](https://implisense.com/en/companies/ostrakon-software-gmbh-tuebingen-DEL5BWTY1V64);
  [BioRegio STERN listing](https://www.bioregio-stern.de/en/node/496)
- Ostracon (LINE / Finschia): [Finschia/ostracon](https://github.com/Finschia/ostracon);
  [LINE launches Finschia](https://linepluscorp.com/pr/news/global/2022/118)
- Ostrakon-VL: [arXiv 2601.21342](https://arxiv.org/abs/2601.21342)
- PapaDanielVi/ostrakon: [pkg.go.dev](https://pkg.go.dev/github.com/PapaDanielVi/ostrakon@v0.1.9)
- PyPI JSON API and simple index, npm registry, crates.io API, Maven Central search, pkg.go.dev,
  `rdap.org`
- Earlier name record: [2026-06-10 name clearance](2026-06-10-name-clearance.md); rename:
  [2026-12-04 rename to Ostrakon](2026-12-04-rename-to-ostrakon.md)
