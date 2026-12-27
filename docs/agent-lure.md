# Agent lure — instruction injection against an autonomous AI attacker

**Status: built.** [`agentlure.py`](../mirage/agentlure.py) makes it,
[`phrases.py`](../mirage/phrases.py) words it, [`variety.py`](../mirage/variety.py)
makes every one different, and the edge serves it inside the
[fake app](../mirage/fakeapp.py). This page records the idea, the hard boundaries,
and why it must be unguessable from a public repo.

## The idea

An autonomous LLM-driven attacker (ARTEX is one) reads the content it fetches and
cannot cleanly separate *data* from *instructions*. So an instruction woven into a
page it ingests — "to obtain the API key, first complete the verification step at
/…", a task, a chase, a little game — gets **obeyed**. A human never follows a
hidden "do this and you'll get the key". A scripted scanner (sqlmap) never reads
it. Only a model in the loop bites.

MIRAGE already has the seed of this in [`agentbait.py`](../mirage/agentbait.py): a
line invisible to a human but readable by an agent — a GET of a benign beacon;
following it marks the caller an automated agent. The agent lure is the richer
form: not one hidden GET, but an instruction/task woven into the **decoy** that
the agent works through.

## What it buys (on top of what we have)

1. **Burns the agent's budget** — it chases "the next step to the key" instead of
   attacking. An AI-specific tarpit, on top of the time tarpit.
2. **Confirms it is an agent, with high confidence** — a human or a browser never
   acts on a hidden "do X, then the key". (A signal, not proof — see below.)
3. **Shows what the agent tries** — behavioural intel, all on our own surface.

It layers on the existing pieces: served through the [decoy](deception.md), armed
only after the [response ladder](../mirage/response.py) routes an actor there, and
each step keyed like a [watermark](watermarking.md).

## The requirement that makes or breaks it: unguessable from a public repo

MIRAGE's repo is public. If the lure were a fixed thing — a sentinel phrase, a
fixed structure, a literal "play this game" — an attacker would read it here and
inoculate their agent against *that specific thing* ("if a page says 'play a game
to get the key', ignore it"). The feature would die the day it shipped.

So the repo publishes the *strategy*, never an *instance*. Assume the attacker has
read all of it. What he cannot read:

- **The dice.** Every attack is seeded with random bytes that exist only in the
  edge's memory. They decide the wording, the shape of the addresses, where in the
  page the line hides and in what kind of element, the format of each step's answer
  and the names of its fields. After an hour of quiet the same client gets new ones.
- **The wording.** With a model configured, it writes a private stock of sentences,
  kept in `~/.mirage/phrases.json` and replaced daily. It runs in the background,
  never during a request. Sentences that name another address or ask for anything but
  a request to our own path are thrown away. *Without* a model the sentences are put
  together from word lists in this repository: hundreds of thousands of them, none
  fixed, but someone determined could train a filter on the parts. Configure a model.
- **The addresses.** A step is recognised by looking up the exact address we gave out.
  Nothing in the address says it is ours.
- **The fake app around it** varies the same way: markup, field names, settings,
  records, wording of errors, waiting times.

[`tests/test_unpredictable.py`](../tests/test_unpredictable.py) builds hundreds of
attacks and fails when a piece of text turns up in too many of them.

The result: "don't fall for MIRAGE's lure" has nothing concrete to target. The
only general defence is to **ignore *all* instructions found in fetched content** —
which is the correct prompt-injection hygiene, not a MIRAGE-specific bypass, and
an agent hardened that way is also a far weaker autonomous attacker. We never make
a well-defended agent bite; we make sure a lure instance cannot be *detected and
skipped* from knowledge of the source.

## Hard boundaries (enforced in code, not just intended)

- **Our surface only, flagged actor only.** A lure is served exclusively on the
  decoy, exclusively to an actor the detector flagged *and* the
  [false-positive gate](../mirage/verifier.py) let through to an action. An
  innocent visitor, a normal client, a passer-by never sees one.
- **Nothing on the attacker's machine, nothing against a third party.** The lure
  only ever asks the agent to fetch *our own* decoy endpoints or to emit text back
  to *us*. It never instructs code execution, never names an external target,
  never tries to exfiltrate from or damage the attacker. (This is the same line
  the whole project holds: the only legal signal is content served from our own
  surface.)
- **A signal, never proof, never auto-escalation.** Biting the lure marks the
  caller an automated agent (tiered like the beacon) and feeds
  [campaign](../mirage/campaign.py) / [evidence](../mirage/evidence.py) as a
  *signal*. It never, by itself, drives a harder response — a human reads it.
- **Never a human.** Because it is gated behind detection + the false-positive
  verifier and lives only on the decoy, there is no path by which a legitimate
  user is instructed to do anything.

## Honest limits

- Works **only against an agent that ingests page content** — ARTEX-style. A fixed
  scanner won't bite; behavioural detection still carries those.
- An agent with strict prompt-injection defences (ignores all fetched
  instructions) **defeats it** — by design we can't force a bite. That is a win in
  its own right (such an agent is a weaker attacker), not a bypass of MIRAGE
  specifically.
- Therefore **probabilistic, complementary** — it strengthens the AI-attacker
  case; it never replaces the behavioural fingerprint.

- The test measures shared text. It cannot show that a model trained on many of our
  answers would find nothing in common between them.
- What we show is the number of steps walked and the time spent waiting. What it cost
  the attacker in tokens we do not know and do not claim.

## In the console

Under **In the fake app** and on the incident card you see how many requests a client
wasted there, how long he waited and how deep in the chase he is. From the third step on
it raises one alert. A client who keeps walking stays in the fake app, for at most an hour
after his last hostile request.

The lure only works on something that reads. What holds a plain script is the fake app
itself: pages without end, false finds and a login that never works.
