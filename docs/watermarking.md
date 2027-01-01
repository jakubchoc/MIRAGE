# Knowledge watermarking — recon→exploit linkage

> **Status.** Two things are built, and they differ in what they can link:
>
> - **Planted addresses** (always on). The edge hides an *invented* address, and a
>   reference value in JSON, in the answers a flagged session gets
>   (`mirage/watermark.py`). They lead nowhere in your app: whoever uses one from another
>   session gets an answer that says nothing, and is linked. An attacker who ignores
>   them and goes for a real address is **not** linked.
> - **Aliases of real addresses** (experimental, **off** unless you switch it on). A
>   flagged session sees real addresses under names of its own, and the edge leads each
>   back to the real one (`mirage/aliases.py`). See
>   [Aliases of real addresses](#aliases-of-real-addresses), including why you may not
>   want it.

## The idea

Identify an attacker by **what he knows**, not by how he behaves.

An attack has two phases that usually run from different infrastructure:
**reconnaissance** (map the app, read its JavaScript, find hidden endpoints and
parameters) and **exploitation** (hit what recon found, often from a fresh IP,
a new VPN exit, or a different tool). The one thing the attacker carries across
that gap is his *knowledge* of the app.

So we give each recon session a functionally identical app whose **recon-only
surface is uniquely watermarked** with random marks. When a later
request — from a new IP, over Tor, with a different tool — uses an artifact that
only ever appeared in recon session *S*, we can link the exploit back to *S*
with certainty. To evade it, the attacker would have to discard everything he
learned during recon, which defeats the point of reconnaissance.

This is the same spirit as the keyed decoy ([`deception.md`](deception.md)):
behavioral fingerprinting is the **router** that decides *who* gets a
watermarked surface; the **mark**, not behavior, is what proves the link.
It obeys the same invariants — nothing runs on the attacker's machine; we learn
only from what he sends back to us; the mechanism is public, the marks
exist only on your server.

## Mechanism (v0)

1. **Mark only what recon finds**, never anything a normal user reaches by clicking or
   sharing a link: comments, inert elements, a field in a JSON answer. A planted
   address starts with your app's own API prefix when `--learn` has shown one.
   Script bundles, source maps, `robots.txt` and sitemaps are left alone, because
   caches keep them.

2. **A random mark, looked up.** Each attack gets its own random marks
   ([`variety.py`](../mirage/variety.py)). Their length and alphabet, the path or field
   name around them and the way they are hidden in a page
   ([`weave.py`](../mirage/weave.py)) differ every time, because anything constant could
   be read here and filtered out. They stay the same while a session keeps coming. We
   store what we gave to whom and recognise a mark by finding it there, not by its look.
   The `session_key` is a cookie or an address; it defines what a "session" is.

3. **Storage.** What was given to which session is kept in SQLite
   (`~/.mirage/watermarks.db`), like the rest of the store.

4. **Detection event.** A request whose mark belongs to a *different* session
   than the current one means knowledge was carried across identities → link the
   two sessions, probably one actor. The edge prints it (`MARK REUSED`) and notes on that
   log line which address the mark was given to (`mirage/links.py`). The console shows it
   at both addresses and raises one alert per pair. **Nothing acts on it by itself:** an
   attacker can send such a link to someone who knows nothing, so nobody is slowed,
   moved or refused for it.

## Aliases of real addresses

A flagged session is given `/api/real/orders` as, say, `/api/real/7f0c…`. The edge turns
that back into `/api/real/orders` before anything else happens, so the app answers as
always and every rule of MIRAGE (a closed path, the log, the search for holes) works with
the real address. If the name comes from another session, that one is linked to the
session it was given to.

```bash
python -m mirage edge --upstream http://127.0.0.1:3000 --alias /api/    # or MIRAGE_ALIAS_PATHS
```

| Question | Decision |
|---|---|
| **Which addresses?** | Only under the paths you name, never the whole site. |
| **Where in an answer?** | JSON values, `data-` attributes and HTML comments: what a script or a reader of the source finds. |
| **Shared links** | Links, forms and anything else that ends up in the address bar are never renamed. A person could pass such an address on, and whoever opened it would be taken for the attacker. |
| **Caching** | A renamed answer is `no-store`. Cacheable files (scripts, styles) are never touched. |
| **An address that is also somewhere we do not touch** (a script in the page, a sentence, part of a longer address) | It keeps its real name everywhere in that answer. Two names side by side would give the scheme away and gain nothing. |
| **What he already knows** | An address he asked for or was shown before he was flagged keeps its name. |
| **What he sent himself** | Gets no name, or he could have us make one for an address of his choice. |
| **Apps that build addresses in JavaScript** | Left alone. `base + "/orders"` cannot be renamed safely, and a changed script would fail its integrity check. |
| **Expiry** | A name works for `MIRAGE_WATERMARK_TTL_DAYS` after it was last given out (90 days), also after a restart. After that, or once aliases are switched off, it is an unknown address to your app. |
| **What the name looks like** | Only the last part changes, to something random that says nothing of the real one. Its form is thrown anew for every session. |
| **Everyone who is not flagged** | Gets every byte as the app sent it. |

### Reasons not to use it

- **It covers little in many apps.** A single-page app has all its addresses in the script
  bundle, which everyone can read and we do not change. There this links almost nobody.
- **Addresses can be guessed.** Someone who tries `/api/orders` because everybody has one
  needs nothing we gave him.
- **Two sessions compared show it.** The same answer with two different names in it says
  that someone is renaming. He learns that he was flagged, and can then ignore what
  differs. We claim no resistance to this.
- **The app can give the real name away**: in an error text, a redirect, or an answer
  to someone who is not flagged.
- **A rule in front of MIRAGE sees the other name.** If nginx or Cloudflare refuses
  `/api/admin` by its exact address, a name for it would pass. Rules for a whole part of
  the site (`/api/internal/`) go on working, as only the last part changes. Do not
  name paths here that something in front of MIRAGE protects address by address.
- **A visitor flagged by mistake** may find something broken: a script that compares an
  address with a fixed text, or signs it.

It is worth trying where the answers of the server itself tell of addresses that no
script mentions: an API that links its own resources, server-made pages, comments left
in them. Whether it links real attackers more often than the planted addresses do has not
been measured.

## The hard constraints — solve these first

They decided what was built and what was left out.

- **CDN / Cloudflare caching is the killer.** If per-session content is a static
  JS bundle and a CDN caches one session's copy, every visitor is served session
  *S*'s watermark and the whole scheme collapses — and worse, it would *falsely*
  link unrelated users. **v0 therefore watermarks only the non-cacheable
  surface** — API responses, error strings, per-session tokens and cookies —
  never a cacheable static asset. This is the central design constraint, not a
  footnote.
- **Legitimate carry-over = false positives.** Users share links, browsers cache
  JS, proxies re-serve content. Every way a benign mark could cross sessions must
  be enumerated and designed around; that is exactly why v0 avoids the shareable,
  cacheable surface and marks only what a human does not pass along.
- **Collusion.** Two attacker sessions can be compared to spot and strip what
  differs between them — the classic attack on fingerprinting/traitor-tracing
  codes. v0 does not claim collusion resistance; we state the limit honestly.

## Prior art — read before claiming novelty

The individual primitives here are **not new**, and some are **patented**. We
state this plainly; MIRAGE's contribution, if any, is a narrow open-source
synthesis, not the invention of the primitive.

- **Polymorphic web defense (Shape Security, now F5).** Serves web code that
  changes between servings so automation can't rely on a fixed structure —
  consistent identifier renaming across HTML/CSS/JS, pseudo-random transforms,
  known-library exclusion to keep latency low. Goal: *break* automated tooling.
  Ours is the opposite — we *want* the attacker to keep and reuse the mark, so we
  can *link* recon to exploit, not frustrate his tools.
  ([US9438625B1](https://patents.google.com/patent/US9438625B1),
  ["Polymorphism as a Defense for Automated Attack of Websites"](https://rd.springer.com/content/pdf/10.1007/978-3-319-07536-5_30.pdf))
- **Honeytoken-tracker patents.** This is the closest prior art and must be taken
  seriously: dynamically generating **attacker-specific honeytokens unique to a
  resource** so a later attack traces back to where it was obtained, building an
  "attack lifecycle and attribution map" — with token types including web
  beacons, embedded links, and cookies. This is essentially our recon→exploit
  linkage at the primitive level.
  ([US11057429](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/11057429),
  [US11057428](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/11057428),
  [US10609048](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/10609048))
- **Traitor tracing / fingerprinting codes** (Tardos, Boneh–Shaw). The theory of
  handing each recipient a uniquely marked copy to identify the source of a leak;
  collusion resistance is the known hard problem, and schemes split into public
  vs secret tracing. The theoretical backbone of "unique mark → identify source."
  ([Traitor tracing](https://en.wikipedia.org/wiki/Traitor_tracing))
- **Moving Target Defense / deception-as-MTD.** Diversifying the attack surface
  to widen the attacker's information gap; deception detects attackers even
  before they exploit, but is "insufficient alone." The hard part is the policy
  of *when* to change, not the diversification itself.
  ([Han et al., MTD '17](https://www.s3.eurecom.fr/docs/mtd17_han_deception.pdf))

**Honest position.** The primitive — a unique per-session mark used to attribute
a later action — exists and is patented. If MIRAGE has a contribution it is
narrow: the specific target (the *recon-only* surface of a web app), the pairing
with the behavioral router (mark only who earned it), and a self-hosted
open-source implementation. **Do not describe this as novel in the README.**
Because the patents above are live, review them before any claim of originality
or any use beyond this personal open-source project.

## Test plan

- **Unit:** mark determinism (same session → same surface on revisit), uniqueness
  across sessions, no collision, resolution to the real handler. Done
  (`tests/test_watermark.py`, `tests/test_aliases.py`).
- **Through the whole edge:** recon from one address, the exploit from another through a
  real address, linked; ordinary visitors get identical answers. Done
  (`tests/test_aliases.py`), with a scripted attacker.
- **Lab (the real proof):** an ARTEX recon session from identity A, then an
  exploit from identity B (new IP/UA) → **must link A→B**. Benign Playwright
  users who share links and reload cached pages → **must not link** (the
  false-positive test that matters most). Not done yet.

## What v0 deliberately does NOT do

- Watermark any cacheable or shareable surface (see the CDN constraint).
- Claim collusion resistance.
- Claim novelty (see prior art).
