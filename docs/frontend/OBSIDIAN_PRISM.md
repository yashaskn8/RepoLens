# Obsidian Prism redesign and qualification

The design decisions and material rules live in [DESIGN.md](../../DESIGN.md). Local browser captures and tool output live in [artifacts/obsidian-prism](../../artifacts/obsidian-prism/). The artifact directory is ignored by the repository.

## Baseline and route inventory

The checkout was on main at `eeefbf5a562dbf1c08a901386b0700dfb8ac7628`. Backend ingestion and scan files, one backend test, frontend manifests and the lint script had existing local changes. Those files were outside the redesign. The initial frontend type check, lint and 270 unit tests passed using the installed dependencies.

The existing interface used the same purple fog and translucent card treatment across marketing, navigation, and dense evidence. It showed fake window controls on the public preview, labeled an unavailable engine “Active,” and displayed unloaded counts as zero. The original header exposed both desktop navigation and a mobile control at desktop widths. Baseline screenshots follow the order in this table.

| Index | Route | Existing surface and redesigned presentation |
| --- | --- | --- |
| 0 | `/` | Repository URL and branch presets, public navigation, login and registration dialogs, conceptual graph, example PR impact and patch checks, capabilities and footer. Split editorial intake, original optical assembly, labeled workspace preview and workflow directory. |
| 1 | `/dashboard` | Service health, PR history, scan count and launcher. Combined metric strip and recent activity, with unavailable and empty values distinct. |
| 2 | `/scan` | Repository and branch input, sample repositories, capability disclosure, submission, progress, scan history and analysis sequence. Responsive intake and activity columns. |
| 3 | `/scans/[id]` | Scan identity and revision, coverage, report actions, findings, telemetry, adaptive metadata, contract coverage, workflow stream and dependency information. Compact result header and clearer inspection surfaces. |
| 4 | `/findings` | Search, severity, pagination and retries, evidence and remediation. Severity keyline, source-first heading, separate evidence and recorded guidance. |
| 5 | `/architecture` | Workspace navigation, scan presets, analysis stages and capability catalogue. Stage index with an inspector, followed by a capability list. |
| 6 | `/change-analysis` | PR URL and exact commit form, submission validation, history and retries. Revision launcher with named modes and compact records. |
| 7 | `/changes/[id]` | Diff, affected callers, contract deltas, summary, telemetry and publication preview. Responsive file index, evidence panes and scoped publication controls. |
| 8 | `/remediation` | Finding selection, research, plan, patch proposal, verification, human review, and guarded delivery preview. Patch diff, separate approval state, and accessible confirmation dialog. |
| 9 | `/account` | Session identity, login and sign-out, role permissions, CSRF status and local cache actions. Session and authorization panels with neutral treatment of unavailable proof. |
| 10 | `/operations` | Operator-only runtime diagnostics, loading, retry and unavailable observations. Grouped persistence, queue, and provider observations. |
| — | Unmatched route | Obsidian Prism 404 with routes back to the workspace and repository intake. |

Root layout supplies the token and material layers, authentication provider and metadata. Shared shell components include the desktop rail, mobile drawer, breadcrumb, account actions, role marker, service status, quick find and footer. Shared controls include buttons, cards, badges, inputs, selectors, alerts, tabs, dialogs, loading states and empty states. Code and data surfaces include the relationship graph and node inspector, workflow timeline, findings and source excerpts, structural and unified diffs, contract tables, patch review, and the delivery and publication previews. Static assets comprise the original prism SVG and the inline brand mark. API access, polling, account scoping, stream handling, and workflow mutations use the existing frontend and server contracts.

## Reference decisions

| Reference | Adopted principle | Application |
| --- | --- | --- |
| [Linear refresh](https://linear.app/now/behind-the-latest-design-refresh) | Separate where you are from controls for what you are viewing | Breadcrumb and independent evidence tab bar |
| [Vercel Geist](https://vercel.com/geist/introduction) | Monospace for technical values, systematic contrast and compact controls | Revision identifiers, file paths, and labeled status |
| [Raycast](https://www.raycast.com/) | Give the product one clear visual centre and make navigation work from the keyboard | Static instrument illustration and a focused quick-find dialog |
| [Resend](https://resend.com/) | A restrained technical palette with product craft carried by a signature visual | Machined blue-steel ring and layered repository planes |
| [Cursor](https://cursor.com/) | Keep changed files close to code and context | File index, current evidence and review in a responsive layout |
| [Warp](https://www.warp.dev/) | Present the workflow as a sequence with a visible current stage | Analysis pipeline index and inspector |
| [Primer](https://primer.style/) | Use clear artifact labels and localized review controls | Readable diffs and evidence blocks |
| [Sentry](https://sentry.io/welcome/) | Lead with the diagnosis and scope before low-level data | Finding titles, severity, source and guidance |
| [Supabase](https://supabase.com/) | Use copy and navigation to expose real capabilities | Public workflow directory |
| [shadcn dialog](https://ui.shadcn.com/docs/components/dialog) | Give the title, description, actions, and focus boundaries distinct roles | Native dialog with accessible title and trigger focus restoration |
| [Tremor](https://www.tremor.so/) | Align metric labels, units and values in a compact shared surface | Dashboard metric strip and operations ledger |
| [Craftwork gallery](https://craftwork.design/inspiration/websites) | Keep a substantial visual and primary task together within the first screen | Asymmetric intake and lens stage with bounded page gutters |

The three directions are compared in [DESIGN.md](../../DESIGN.md). The selected design uses the repository as the first action. Glass received a bounded role in the toolbars and overlays. The diagrams, severity states and reviewer actions retain direct labels. The public illustration and preview show conceptual data. The numerical dashboard and operations views use returned observations.

## Plugin-to-command execution matrix

Paths in commands are relative to the named installed resource unless stated otherwise. Manual playbooks ran in this chat against the code and screenshots. Local evidence distinguishes these from executable invocations.

| Resource | Invocation, purpose, and stage | Evidence or disposition |
| --- | --- | --- |
| Awesome DESIGN.md | Reference taxonomy and a repo-owned design specification during research and synthesis | [DESIGN.md](../../DESIGN.md). Direct GitHub catalogue inspection excluded under the no-GitHub instruction. |
| Next Shadcn Dashboard Starter | Dashboard anatomy reference during research | Its public demo was unavailable to the research tool. No remote repository or template installation used. Shared rail and tabular data layout were implemented in RepoLens. |
| UI/UX Pro Max | `scripts/search.py --design-system`, `--domain ux`, and `scripts/validate_data.py` during research and synthesis | `uiux-system.md`, `uiux-ux.txt`, `uiux-data-validation.txt`. The sidebar, status strip, data list and scope recommendations informed the work. The light palette and suggested charts were omitted for this brief. |
| shadcn/ui | Guide and component documentation applied to dialog structure, focus, label and description rules | Native dialog, input, button and tab changes. The app has its own CSS and controls, so the registry installer and generated components were excluded. |
| Tremor | Documentation examples during metric layout review | Grouped real metrics and readable values. A chart or chart dependency would add a surface without a measured time series. |
| Impeccable | Manual `critique`, `audit`, `layout`, `typeset`, `colorize`, `bolder`, `overdrive`, `animate`, `polish`, `adapt`, `harden`, `optimize`, and `document`. Local checksum-verified engine `detect --list-rules`, `detect --json`, and `foundations` | `impeccable-rules.json`, `after-impeccable.json`, `impeccable-foundations.txt`. Directional reflections, display sizing, data density, responsive navigation, and motion limits. Online worlds, installations, telemetry setup, and agent journeys were excluded. |
| Taste Skill | v2.5.1 guide, layout, effect, copy and perf review. `copy-lint.mjs`, `consistency.mjs`, and `perf.mjs` invoked against local inputs | `taste-copy.txt`, `taste-consistency.txt`, `taste-perf.txt`. Retained reduced motion, mobile input stacking and bounded static art. The consistency scanner reported a CDP socket closure. Independent Playwright captures provide the render evidence. |
| Hallmark | Local theme catalogue, manual reference study, `redesign` and `audit` playbooks, `theme.mjs list` and `sloplint.mjs` with app scope and render requested | `hallmark-themes.txt`, `before-hallmark.txt`, `after-hallmark.txt`. Replaced fake window chrome and removed duplicate section eyebrows. Hallmark render initially needed a local Puppeteer package. Its browser probe subsequently timed out with that package installed in ignored test artifacts. Its metadata failed the stricter Anthropic frontmatter validator. |
| Overhaul UI | Manual `audit`, `critique`, `overhaul`, `layout`, `typeset`, `colorize`, `harden`, `states`, `responsive`, and `polish`. Ran `slop-scan.mjs`, `a11y-lint.mjs`, `motion-lint.mjs`, `contrast.mjs`, `palette.mjs`, `scale.mjs`, `tokens.mjs`, and `report.mjs` | Before and after reports, palette and scale output. Reduced secondary gradients, removed click handlers on evidence content, surfaced form labels, and converted the operations card grid to a metric ledger. |
| Anthropic Frontend Design | Guide applied directly to composition and art direction | Original lens and prism layers, asymmetric homepage, restrained but distinct app and marketing typography. |
| Taste Skill Classics | High-end visual design, industrial, minimalist and alternate layout guides used as reference lenses | Machined ring details, measured negative space and an evidence legibility pass. No framework or template swap. |
| NVIDIA SkillEvaluator | Installed command and tier documentation inspected | Local CLI not on PATH. Provider, Docker and agent-driven evaluation stages were excluded. The authoring metadata check and native product tests cover separate static and behavioral evidence. |
| Anthropic Skill Creator | `quick_validate.py` on Hallmark, Impeccable, and Unslop Design | Hallmark used extra frontmatter keys. Impeccable and Unslop Design passed metadata validation. Agent-run evaluation loops excluded. |
| Agent Skill Eval | Local executable discovery and adapter scope review | No callable local executable was found. Hosted or agent-driven evaluations were excluded. |
| Skills Evals | Installed setup guide for scenario-based evaluation and evidence | Applied manually to the local browser fixture cases and explicit expected outcomes. Remote runner setup and additional agent evaluation excluded. |
| Unslop | Manual spacing, color, icon, copy, type, layout and motion pass | Remove fake browser chrome, emoji that were acting as icons, and repetitive surfaces. Story and static snapshot transfer scripts do not fit an existing runnable React app. |
| Unslop Design | `slop-scan.py`, `unslop-score.py`, `validate.py`, and `web-audit.mjs` | Before and after output, plus an actual landing-page render audit at 390, 768, and 1440 px. Windows UTF-8 mode resolved the first scanner output failure. Grade serves as heuristic feedback. No suppressions were added for intentional glass. POSIX hooks and GitHub annotations excluded. |
| AI Slop Detector | `scan.mjs` before and after, plus `tests/run.mjs` for scanner fixtures | `before-ai-slop.txt`, `after-ai-slop.txt`, `ai-slop-self-test.txt`. Reduced repeating card grids and ghost status decoration. |
| Molveau Skills | Local `anti-slop/scripts/detect-tells.mjs`; manual design-inspiration-index, design-grill, UI, UX, motion, and writing review | `before-molveau.txt`, `after-molveau.txt`. Adopted product gallery for reference selection, release critique for evidence-led density, and single-agent execution in place of the delegated grill runner. |

Supporting workflows included CodeGraph sync and targeted source inspection, Ponytail reuse review, incremental and test-driven changes for dashboard availability, frontend UI engineering, and Playwright. Duplicate skills used their installed local copy once. Source references were read without running remote code, auto-installing hooks, or creating independent agent runs.

## Sequential review and corrections

| Perspective | Finding and correction | Targeted verification |
| --- | --- | --- |
| Creative direction | P1 generic gradient dashboard and public window imitation. Rebuilt around original optics with titanium and carbon material roles. | Before and after landing and dashboard captures |
| Product design | P1 fixed test viewport left an unused band at the right edge of a maximized browser. Replaced that tab with a native-size tab and removed the desktop container cap. | Native 1536 CSS px viewport and 1521 CSS px document width, accounting for the native scrollbar |
| Enterprise design | P1 narrow PR sidebar broke “MODIFIED” into individual letters and the duplicate path compressed the tab row. Reorganized the file tile and removed the duplicate path from the toolbar. | Desktop and mobile PR detail captures with a long source path |
| Anti-slop | P2 repetitive labels, emoji and generic glows. Simplified presets and product sections, kept optical reflections on a limited set of surfaces. | Before and after tool logs and direct inspection |
| Accessibility | P1 graph nodes were pointer-only and form labels were visually adjacent without association. Native buttons, associated labels, real dialog focus isolation and visible focus rings. | Keyboard graph and drawer tests, login fields, contrast pairs |
| Performance | P2 remote font import and repeated backdrop blur on cards and badges. Removed the font dependency and localized blur to overlays and toolbars. | Build output, absence of external assets in intercepted browser runs, lab measurements |
| Security product design | P1 unavailable counts looked like zero, and the account token badge made an unsupported validation claim. Matched values to availability and labeled cookie presence separately from server-side policy. | Dashboard availability regression test and account render |
| Adversarial use | P1 the signed-in workspace link was hidden on mobile after login. Kept it visible in signed-in public navigation. | Fixture login and desktop/mobile route checks |
| Maintenance | P2 repeated card styles and inline modal backdrops. Centralized materials, responsive layout and three confirmation dialog presentations. | Type check, lint and unit suite |
| Release review | P1 early dev captures sometimes recorded a transient 404 during HMR. Repeated checks against a separate local production build with expected headings and status codes. | Final browser report |

## Final local acceptance

| Check | Status | Evidence |
| --- | --- | --- |
| Route coverage and responsive browser render | PASSED | 66 successful renders covering 11 routes at 320, 390, 768, 1024, 1440, and 1920 CSS px. Expected headings rendered, with zero document overflow or clipped controls in the sampled bounds. Desktop and mobile captures were visually inspected. |
| Native desktop fit | PASSED | In the original maximized Chrome window, the viewport matched its 1536 CSS px outer width. The page and its header occupied the available 1521 CSS px after the scrollbar. |
| Functional regression | PASSED | Clean dependency install into an ignored local build directory, type check, lint, 271 unit tests and optimized production build. |
| Fixture workflow coverage | PASSED | 23 interaction assertions including account creation, sign-in failure and recovery, sign-out, scan and PR submission, evidence, keyboard navigation, approval-gated previews, and standard-user restrictions. Fixture interception observed zero requests to external origins. |
| Accessibility | PASSED for the measured checks | axe found zero violations across 15 route/viewport samples. Manual checks covered focus return, graph buttons, reduced motion and sampled contrast. Contrast checks reported 6.32:1 for supporting text on elevated titanium, 8.17:1 for selected text, 7.35:1 for primary-button text, and 3.2:1 for the field border against its fill. Automated review left some contrast and ARIA cases for manual evaluation, so this is limited coverage rather than a WCAG conformance determination. |
| Lab performance | PASSED for measured LCP and CLS samples | Reported LCP samples peaked at 728 ms and sampled CLS peaked at 0.071 on the local optimized build with synthetic data. Missing LCP entries are excluded from the reported peak. Production field measurements and field INP are unverified. |
| Plugin coverage | PARTIAL | The matrix records all 19 requested resources. Executable scans, manual playbooks, and unavailable or disallowed commands have separate evidence. Unslop Design's aggregate heuristic improved from 0 to 32 out of 100 and still reports warnings. Its rendered landing audit found no horizontal scrolling at its three widths. Hallmark's rendered probe and Taste's independent browser/performance probes could not complete. |
| Live delivery and hosted verification | NOT_EXECUTED | All authorization and preview checks used synthetic local responses. No remote review or delivery was attempted. |

Local artifacts include the [route gallery](../../artifacts/obsidian-prism/desktop-route-gallery.png), [native browser capture](../../artifacts/obsidian-prism/native-width-landing.png), [production browser results](../../artifacts/obsidian-prism/browser-results.json), [browser harness](../../artifacts/obsidian-prism/browser-final.mjs), [unit test output](../../artifacts/obsidian-prism/final-unit.txt), [build output](../../artifacts/obsidian-prism/final-build.txt), [changed-file inventory](../../artifacts/obsidian-prism/changed-file-inventory.txt), and [skill fingerprints](../../artifacts/obsidian-prism/installed-skill-fingerprints.json).

The source scanners disagree with some intentional design choices. The glass audit warnings cover bounded optical controls, with opaque carbon behind code and tables. The hero's second line is steel-colored to connect the text to the original optic. Its role is isolated to the hero and confined to a background with high contrast. The technical type marks real branches and revision values. No warning suppression was added. The published design system and captured render, together with the measured checks, are the evidence for these decisions.
