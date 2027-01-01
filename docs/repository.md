# Repository layout
```
CONCEPT.md              the full concept (problem, pillars, architecture, roadmap)
CLAUDE.md               working conventions for this repo
CONTRIBUTING.md         how to run, test, and contribute (stdlib-only, the hard lines)
DEPLOY.md               one-command Docker deploy + settings
Dockerfile / docker-compose.yml   self-host: edge + console; docker-compose.demo.yml: the demo
docs/
  deception.md          pillar-2 canary/deception design
  agent-lure.md         the endless chase only an AI attacker walks, and why reading this repo does not help him
  watermarking.md       recon->exploit linkage design + honest prior art
  prior-art.md          where MIRAGE sits vs Thinkst, F5 Shape, deception grids, LLM-agent honeypots
  sample-report.md      an example incident report (what `mirage report` produces)
mirage/                 the package
  demo/                 `mirage demo`: a shop, two scripted attackers, both sides on one page
  ingest.py             read a request stream (file, stdin, or live tail), pluggable line parser
  connectors.py         universal intake: auto-detect nginx/clf/caddy/traefik/json, field-map escape hatch, group by IP
  cluster.py            behavioral clustering: recover actors from the stream
  fingerprint.py        behavioral feature vectors + weighted distance
  detector.py           actor -> {is_attacker, score, mode, evidence}
  appmodel.py           learn the defended app (surface, naming, stack) — feeds deception
  secret.py             per-install secret key (Kerckhoffs: the only secret)
  decoy.py              mint an app-native keyed decoy for a flagged actor (pillar 2)
  mimicry.py            generate the decoy's believable body (LLM or deterministic)
  llm.py                optional bring-your-own LLM backend (out-of-band only)
  tripwire.py           catch a touch on a decoy — the zero-false-positive signal
  memory.py             remember actors across time — recognize the one who returns (SQLite)
  watermark.py          per-session recon watermark — link a later exploit back to its recon
  aliases.py            real addresses under another name for a flagged client (experimental, off)
  agentbait.py          an invisible beacon an AI agent follows — detect automated attackers
  variety.py            never the same twice: the random source behind everything we fake
  phrases.py            the lure's wording, written by your model and kept on your server
  seen.py               what each client was given, to be given to him again
  links.py              who came with something only another client was given
  likeness.py           invents more of your site from the pages he has seen
  visits.py             how busy the fake app keeps each decoyed client
  weave.py              addresses, hidden lines and short answers, different in every attack
  agentlure.py          an endless unlock chase only an AI attacker walks (time sink + signal)
  bodies.py             read a request body whole and exactly once, or refuse the request
  fakeapp.py            what a decoyed attacker is answered by instead of the real app
  edge.py               reverse-proxy shim — weave marks into a real app, catch reuse at the edge
  response.py           turn a verdict into a graded directive (warn/slow/decoy) + the autonomy gear
  approval.py           supervised mode — hold a consequential action for operator approval
  directives.py         the watch -> edge seam: bounded, expiring instructions in one shared SQLite file
  closures.py           close a path at the edge — for everyone, or only for one attacker — for a limited time; proposals, reopen, and the operator's word standing
  attribution.py        which addresses belong to one attacker, so a path closed to him follows him and reaches nobody else
  answers.py            what the edge keeps of the app's responses: size, time, names of tell-tale patterns — never a body
  holes.py              reads those answers for a hole an attacker found and asks to close the path — to him, never for everyone by itself
  skeptic.py            the second look: tries to explain a finding away (a rule, then a second model that can only take away), and has a model write the fix
  mode.py               the one switch: deterministic | advisor | autonomous, and what each sets
  models.py             which model does which job: defined by the environment, assigned in the console — by name only
  paths.py              read a request path every way a router might, so a closed path has no second spelling
  actuator.py           turn a cleared SLOW into a hold on the attacker's address, and say what was enforced
  incident.py           bind one actor's detection + response + decoy touches
  brain.py              pillar-3 analyst — a grounded, advisory (or driving) assessment
  verifier.py           false-positive gate — a second, skeptical pass argues the benign case
  campaign.py           correlate flagged actors into campaigns by behavior
  knowledge.py          cite standard identifiers (MITRE ATT&CK, CWE) for what was seen
  evidence.py           tamper-evident forensic package — signed facts kept apart from inference
  report.py             portable incident report (Markdown) for handoff to a human
  engine.py             rolling-window live loop tying it together
  notify.py             alert the operator (terminal + webhook) when the responder acts
  dashboard.py          render detections as a console
  server.py             serve the live console on localhost (+ approve/decline, mode switch, close/reopen, vulnerabilities)
benchmarks/             compare LLM backends for the pillar-3 brain
  run_brain.py          assess a fixed incident set with any backend (or the heuristic)
  compare.py            aggregate the runs into RESULTS.md — the model-choice guide
  RESULTS.md            brain model comparison (Qwen / Haiku / Opus / Fable)
tests/                  unit tests (stdlib unittest)
experiments/
  layer0/               fingerprint de-risk experiments (Gates 0-9)
    target.py           logging HTTP target under test
    run*.sh             capture scripts (actors hit the target, logged to JSONL)
    *.jsonl / *.csv     captured traffic and ground-truth labels (scoring only)

    fingerprint.py      behavioral feature vectors + weighted distance
    sessionize.py       coarse idle-gap split of a flat log stream
    cluster.py          behavioral clustering: un-blend concurrent actors
    detector.py         fingerprint -> {is_attacker, score, mode, evidence}
    dashboard.py        render verdicts as a minimal HTML dashboard

    *_demo.py           end-to-end demos, scored against labels
    artex_compare.py    ARTEX-vs-lab-actor comparison (Gate 5)
    cf_replay.py        replay sequences direct vs through Cloudflare (Gate 9)
    cf_compare.py       origin-observed fingerprint shift under Cloudflare
    RESULTS.md          per-gate findings, with honest caveats
  multi_ip/             clustering never reads the IP (rotation / two tools / shared NAT)
  false_positive/       benign automation draws no active measure (precision/recall)
  interleaved/          why a connector groups by IP: recover an attacker amid concurrent visitors
  duel/                 end-to-end live run: ARTEX attacks, MIRAGE detects + marks it
  duel_benchmark/       the same attacker with and without MIRAGE, judged by the app
```
