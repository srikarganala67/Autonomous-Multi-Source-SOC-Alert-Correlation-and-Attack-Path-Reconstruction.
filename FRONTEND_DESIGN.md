# AEGIS — Frontend Design System & Visual Direction

## 1. Brand Identity
- **Name:** `AEGIS`
- **Subtitle:** `AUTONOMOUS AI GUARDIAN`
- **Tagline:** *"Intelligence That Protects. Insights That Connect."*
- **Tone:** Enterprise defensive intelligence—calm, surgical, cinematic, trustworthy. Closer to a precision aerospace command interface or high-craft industrial product showcase than a neon gaming dashboard.

---

## 2. Color System

| Token | Hex | Purpose |
|---|---|---|
| `--bg-primary` | `#05070B` | Deep space / canvas backdrop |
| `--bg-secondary` | `#0A0F18` | Section / shell surface |
| `--bg-panel` | `#101722` | Elevated surface / data panel |
| `--bg-panel-hover` | `#151E2C` | Interactive row/panel hover |
| `--accent-blue` | `#287BFF` | Primary brand action & network structure |
| `--accent-cyan` | `#00D6FF` | Active signal flow, telemetry highlights |
| `--threat-red` | `#FF4057` | **Restrained** critical threat & attack-path markers only |
| `--warn-amber` | `#F5B041` | Medium severity / pending analyst approval |
| `--success-green` | `#35D49A` | Healthy status, mitigated/approved states |
| `--text-primary` | `#F5F7FA` | Headlines, primary values, key labels |
| `--text-secondary` | `#929DAC` | Body copy, metadata, axes |
| `--border-subtle` | `rgba(146, 157, 172, 0.14)` | Crisp 1px hairlines (no noisy borders) |

**Strict Red Usage Rule:** `#FF4057` is reserved exclusively for critical alerts, confirmed malicious attack-path segments, and destructive/reject cues.

---

## 3. Typography
- **Primary Sans:** `Inter` (tight `-0.03em` tracking on display headings, crisp `400/500/600` weights—no heavy bloated bold everywhere).
- **Monospace:** `JetBrains Mono` for IPs, MITRE IDs (`T1046`), timestamps, event IDs, hashes, and measured metrics (`tabular-nums`).
- **Scale:**
  - Hero Display: `clamp(3.2rem, 7vw, 6.2rem)` / line-height `0.98`
  - Beat Heading: `clamp(2.2rem, 4.5vw, 3.8rem)` / line-height `1.04`
  - Section Heading: `clamp(1.75rem, 3vw, 2.6rem)`
  - Dashboard KPI: `1.85rem` tabular numerals
  - Body: `1rem` (`#929DAC`, max measure `60ch`)
  - Eyebrow / Label: `0.72rem` uppercase tracked `+0.18em`

---

## 4. Signature 3D Environment (Holographic Earth)

Built with **Three.js** + **React Three Fiber**:
- **Procedural Holographic Globe:** High-resolution wireframe latitude/longitude graticule + custom procedural canvas landmass dot-matrix texture (zero broken external image URLs, instant offline load).
- **Atmospheric Rim Fresnel Shader:** Subtle custom GLSL outer glow transitioning `#05070B` -> `#287BFF` -> `#00D6FF`.
- **Network Nodes & Threat Indicators:** Instanced surface nodes (blue/cyan baseline nodes + restrained pulsing red nodes for active threat origins).
- **Orbital Connection Arcs:** Great-circle quadratic Bezier tubes with animated signal packets travelling smoothly along arcs.
- **Floating Telemetry Ring & Subtle Field:** Minimal orbital data rings, calibrated star/dust particle field, and a dark reflective floor plane beneath the globe.
- **Interactive Camera:** Smooth cursor parallax + clickable nodes showing crisp floating telemetry readouts + scroll-driven camera waypoints.
- **Accessibility & Resilience:** Respects `prefers-reduced-motion`, includes WebGL support check & crisp SVG fallback, disposes geometries/materials/textures cleanly on unmount.

---

## 5. Five-Beat Cinematic Scroll Storytelling

Driven by a **single central scroll progress value** (`0.0 -> 1.0`) mapped through a centralized keyframe config (`src/scene/keyframes.ts`) and synchronized with GSAP ScrollTrigger (reversible, smooth interpolation, zero abrupt jumps):

| Beat | Range | Camera & 3D State | Headline Copy |
|---|---|---|---|
| **01 — The Orbit** | `0.00 – 0.20` | Globe rises from darkness, gentle rim lighting, slow axial drift | *"See Beyond the Noise."* |
| **02 — The Signal** | `0.20 – 0.40` | Camera pushes closer; orbital arcs & traveling cyan particles illuminate | *"Every Signal Has a Story."* |
| **03 — The Threat** | `0.40 – 0.60` | Threat nodes pulse restrained red; convergent arcs focus onto target cluster | *"Connect What Others Miss."* |
| **04 — The Intelligence** | `0.60 – 0.80` | Camera tilts slightly; holographic orbital graph rings & floating intelligence callouts emerge | *"From Fragmented Alerts to Connected Intelligence."* |
| **05 — The Response** | `0.80 – 1.00` | Camera glides back & dims backdrop smoothly, revealing the interactive SOC console preview | *"Intelligence Into Action."* — *"Investigate. Understand. Respond."* |

---

## 6. Landing Page Structure
1. **Minimal Fixed Header:** AEGIS monogram + `Overview`, `Intelligence`, `Technology`, `Architecture`, `Live Demo` + right-aligned `GET STARTED` CTA. Subtle translucent backdrop blur activates after scroll.
2. **Sticky 5-Beat 3D Hero Stage** (above).
3. **Intelligence Overview:** Clean editorial grid articulating alert fatigue vs. causal correlation.
4. **Multi-Source Telemetry Pipeline:** Interactive visual flow (Firewall → Auth → DNS → Endpoint → Network Flows).
5. **Correlation & Noise Suppression:** Visual compression breakdown grounded in real measured metrics.
6. **Attack-Path Reconstruction Preview:** Directed temporal chain illustration with MITRE ATT&CK stages.
7. **Explainable Intelligence & Human-Approved Response:** Evidence transparency + analyst gate showcase.
8. **Technology Architecture:** Accurate stack reflecting the actual repository (FastAPI, Python, RF/IF/AE/SHAP, GraphSAGE/NetworkX, SQLite, Kafka, React/Three.js/GSAP).
9. **Final CTA:** *"Understand the Threat. See the Bigger Picture."* (`GET STARTED` / `EXPLORE LIVE DEMO`).

---

## 7. Enterprise SOC Dashboard Shell

10 clean sidebar sections with explicit Live API / Demo Mode status pill in the top bar:
1. **Overview** — KPIs, alert activity, severity/source distributions, correlation compression summary, recent incidents, system health, recent analyst actions.
2. **Live Alerts** — Searchable/filterable table + slide-over investigation drawer showing raw evidence, confidence, source, MITRE context, and status.
3. **Incidents** — Correlated multi-source incident clusters with compression metrics, stage badges, and quick jumps to Attack Graph / Timeline / Playbooks.
4. **Attack Graph** — Interactive directed temporal DAG (zoom, pan, node selection, path highlighting, filters by time window, source, and severity, node/edge inspection panel).
5. **Event Timeline** — Chronological root-cause sequence with timestamps, sources, MITRE tags, entity badges, and causal summary.
6. **Threat Intelligence** — MITRE ATT&CK technique matrix/coverage, IOC cache status, and enrichment lookup context.
7. **Detection & Validation** — Real CIC-IDS2017 ML metrics (including honest Botnet/anomaly limitations), plus Hackathon Correlation Evaluation metrics (Compression Ratio, Attack-Stage Recall, MITRE Accuracy, Correlation Runtime) and dataset provenance badges (`REAL`, `SYNTHETIC`, `NOT LOADED`).
8. **Response Playbooks** — Human-in-the-loop approval queue with `APPROVE` / `REJECT` actions, explicit status badges (`PROPOSED`, `APPROVED`, `REJECTED`, `SIMULATED`), and sandbox state lists (Blocked IPs, Isolated Hosts, MFA Accounts, Frozen Accounts).
9. **Analyst Copilot** — Evidence-bounded investigation report viewer/generator calling `POST /api/v1/copilot/report` with guardrail validation status.
10. **System Health** — Live component health across API, Detection, Streaming, Threat Intel, SOAR, Fraud Graph (clearly labeled separate domain), Correlation Engine, and Copilot.

---

## 8. Anti-Patterns Strictly Avoided
- No excessive glassmorphism or blurry rainbow gradients.
- No glowing neon borders on every card.
- No decorative oversized icons.
- No fabricated "live attack map" numbers disguised as real telemetry.
- No calling the financial fraud graph an "attack-path graph".
