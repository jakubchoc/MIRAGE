# How MIRAGE works

MIRAGE doesn't chase the attacker's identity. Attackers hide behind
VPS → VPN → Tor, so their IP is worthless and chasing it is both walled and
illegal. Instead MIRAGE **marks** them: how a client behaves decides *who* is
worth a decoy, a touch on that decoy is a zero-false-positive hostile signal, and
the decoy carries a secret-keyed token that ties that touch — and any later reuse
of it — back to the same attacker across IP, VPN, and Tor. That link is a
cryptographic match, not a behavioral guess.

> **Don't chase the person. Let the bait name him.**

Behavioral fingerprinting is the **router**, not the proof: it need not be
perfect, only good enough to decide who gets a decoy. The keyed token is what
proves identity.

It is the **blue sibling of [ARTEX](https://github.com/jakubchoc/ARTEX)**
(autonomous red team): same spirit, opposite side — OSS, self-hosted,
bring-your-own-LLM. Not a product; a public repo.

## Three pillars
1. **Behavioral fingerprinting (the router)** — from how a client behaves
   (request volume, how often it probes missing or sensitive paths, pacing,
   burstiness, path depth) MIRAGE recognizes the *tool and playbook*, enough to
   decide who is worth a decoy. It identifies the automation, not the human — see
   the honest limit below.
2. **Deception (the proof)** — a believable, app-native fake surface woven into
   the app. A touch on it is a zero-false-positive hostile signal, and the
   secret-keyed token it carries re-identifies the same attacker on any later
   reuse — across IP, VPN, and Tor.
3. **Autonomous AI brain** — correlates, hypothesizes, decides a response, and
   learns. Defensive analyst/planner, the mirror of ARTEX (advisory in v1).

> **Honest limit.** The behavioral fingerprint identifies the *tool and its
> configuration*, not the person: two operators running the same scanner with the
> same wordlist read as one actor, and one operator who switches from a scanner to
> manual probing reads as two. That is why the fingerprint only *routes* — the
> keyed token, not behavior, is what re-identifies an attacker across IP/VPN/Tor.

## Status
**De-risk done; the detection spine runs.** We first proved the core assumption —
a behavioral fingerprint that is stable (same actor → same signature) and
separable (different actors → different signatures) — across **Gates 0–9**, then
turned pillar 1 into running code in [`mirage/`](../mirage/): a live log is
clustered into candidate actors and each gets an explained verdict, served on a
localhost console. Deception (pillar 2, designed in
[`docs/deception.md`](deception.md)) and the autonomous brain (pillar 3)
now build on this spine — a believable per-actor keyed decoy, a graded response
(warn → slow → route to a decoy), and a grounded, advisory analyst assessment.
Every flag then passes a **second, skeptical model** (the false-positive gate):
it argues the benign case — could this be a monitor, a crawler, a user's own AI
assistant? — and upholds the flag only when no innocent account survives. It
mirrors how ARTEX confirms a finding only after an adversarial retest fails to
disprove it, and it can run on a *different* model than the analyst
(`MIRAGE_VERIFIER_*`). The model sees numbers, not the analyst's text or the
client's requests, and it can only take a flag away: a marginal flag stays
unverified even if the model agrees with it, and so does any flag it answers
unclearly. When it does not answer at all, the rule alone still confirms an attack
payload or a decoy touch and the rest stays unverified; the console and the report
say which of these happened. The result is advice to the operator — the responses
themselves follow the deterministic gate, not this review.

The gates (full write-up in
[`experiments/layer0/RESULTS.md`](../experiments/layer0/RESULTS.md)):

| Gate | Question | Result |
|------|----------|--------|
| 0–3  | Are fingerprints distinct, stable, and separable under stress? | yes, with honest resolution limits |
| 4    | Do real tools separate through one pipeline? | yes |
| 5    | Is **ARTEX** (real adaptive adversary) distinguishable from a human? | yes |
| 6    | Can a detector turn a fingerprint into an *explained* verdict? | yes |
| 7–8  | Can we recover actors from an **unlabeled** log stream? | behavioral clustering: 97% purity, 100% recall |
| 9    | Does the fingerprint survive a real **Cloudflare** edge? | path/status untouched; raw timing is CF's casualty |

Every actor tested — including ARTEX — shares one IP (`127.0.0.1`); separation
is purely behavioral. A dedicated [multi-IP / NAT experiment](../experiments/multi_ip/RESULTS.md)
confirms the clustering never reads the IP: a scanner rotating ten IPs is still one
flagged actor, two tools from two IPs stay apart, and a scanner behind a shared NAT
address is isolated from the benign users sharing it. The request-by-request
concurrency case — many visitors interleaved in live traffic — is handled by the
log connectors, which group candidate sessions by client IP (the IP only groups;
the verdict still reads behavior): an [interleaved-traffic experiment](../experiments/interleaved/RESULTS.md)
shows grouping recover an attacker that pure time-segmentation dilutes below the line.

A [false-positive experiment](../experiments/false_positive/RESULTS.md) then puts
benign automation (an uptime monitor, a crawler, an API client, a broken-link
checker) next to real attackers: the benign clients draw **no** tarpit and no
decoy while both attackers are routed to a decoy (precision 4/4, recall 2/2),
with an honest note on the one case behaviour alone cannot settle — an org's own
aggressive scanner, which is what the LLM verifier and the operator are for.

**End-to-end against ARTEX** ([`experiments/duel/RESULTS.md`](../experiments/duel/RESULTS.md)):
in a live run, ARTEX — driven by an LLM brain — attacked a MIRAGE-defended lab
target. MIRAGE flagged its recon by behaviour, and ARTEX followed MIRAGE's
human-invisible agent beacon, marking itself as an automated attacker. A first
proof that both mechanisms fire against a real autonomous adversary — with the
honest limits (single NAT'd IP, unguarded agent, small sample) in the write-up.
Delivery was also validated through a real Cloudflare edge: marks woven into the
app's own responses by `mirage edge` survive CF transport and, served `no-store`,
are never shared-cached (`CF-Cache-Status: DYNAMIC`).

- Full concept and roadmap: [`CONCEPT.md`](../CONCEPT.md)
- How MIRAGE sits vs existing work (Thinkst, F5 Shape, deception grids, LLM-agent honeypots): [`docs/prior-art.md`](prior-art.md)
