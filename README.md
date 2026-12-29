<div align="center">

<img src="docs/images/logo.png" width="84" alt="MIRAGE logo" />

# MIRAGE

**An open-source trap for whoever attacks your website.**

[![Release](https://img.shields.io/github/v/tag/jakubchoc/mirage?label=release&color=2f6f4f&sort=semver)](https://github.com/jakubchoc/mirage/tags)
[![License: AGPL-3.0](https://img.shields.io/github/license/jakubchoc/mirage?color=2f6f4f)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-2f6f4f?logo=python&logoColor=white)](docs/guide.md)
[![Dependencies](https://img.shields.io/badge/dependencies-none%20(stdlib%20only)-2f6f4f)](docs/guide.md)
[![CI](https://github.com/jakubchoc/mirage/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jakubchoc/mirage/actions/workflows/ci.yml)

[What it does](#what-it-does) · [Three pillars](#three-pillars) · [How it works](#how-it-works) · [Why open source is no help to him](#the-code-is-public-why-does-that-not-give-it-away) · [How it is tested](#how-it-is-tested) · [Try it](#try-it) · [Limits](#honest-limits) · [Docs](#documentation)

</div>

---

A firewall says no, and the attacker tries something else. **MIRAGE lets him think he is
winning.** It stands in front of your website, recognises an attack by how it behaves and
moves the attacker to a copy that looks like your site and has nothing real in it. There
he collects invented data, tries passwords on a login that never works and follows links
that never end. Your app no longer hears from him, and your visitors notice nothing.

![One attack from both sides: on the left what the attackers see, on the right what really happened](docs/images/demo.png)

- **For every attacker.** Scripts and scanners, people, and AI agents.
- **Never the same twice.** Every attack meets other addresses, data and wording, so
  reading this code does not tell anyone what to look for.
- **You decide how much it may do.** It can only advise, or act by itself. Everything it
  does can be undone with one button and ends by itself.
- **Yours.** Self-hosted, plain Python, no dependencies. It works by rules; a language
  model, your own or a hosted one, is optional.

## What it does

| Who attacks | What he meets |
|---|---|
| **A script or a scanner** (most attackers) | Its guesses bring false finds, different in every attack, and it cannot tell which. The links it follows lead to more invented pages, without end. The stolen passwords it tries are spent on a login that never works. |
| **A person** | He stays on the site he knows: your header, your menu, your styles, the pages he has already seen. Only what lies beyond them is invented. |
| **An AI agent** | All of the above, and a line people do not see: what it needs is one more request away. So is the next one. |

And when an attacker finds a real hole, MIRAGE sees it in what your app answered (a
database error, the content of a file, a leaked secret). It proposes to close that one
address, or closes it itself if you let it, for him alone or for everyone, for at most
an hour, until you fix it.

## Three pillars

**1. Recognise: by behaviour, not by address.** An attacker changes his address in
seconds. He does not change so easily how he works: how fast he asks, how often he
misses, what he reaches for, what he puts into a request. MIRAGE judges that and tells
you in words why it flagged someone.

**2. Deceive: the trap.** Whoever is clearly attacking is slowed down and answered by the
fake copy of your site. Some of what he takes carries a mark, such as the password in a
forgotten settings file. If it comes back from another address, MIRAGE knows whom it was
given to.

**3. Decide: rules first, a model if you want.** Rules alone run all of it. Add a model
and it explains each attack, argues for an innocent explanation, and in the autonomous
mode chooses the response. It may choose a milder one than the rules would. It can never
act against someone the rules are not sure about.

## How it works

```mermaid
flowchart LR
    V([visitor]) --> E
    A([attacker]) --> E
    E{{MIRAGE edge}} -->|everyone else| App[your app]
    E -->|the attacker| F[the fake copy]
    E -.->|log of requests| W[MIRAGE watch<br/>judges, decides]
    W -.->|slow, move, close| E
    W --- C[console<br/>only on your machine]
```

1. **Pass.** The edge stands between your web server and your app. It passes everything on
   and writes one line per request: what was asked and what kind of answer came. Never
   the answer itself.
2. **Judge.** `watch` reads the log beside the traffic, so it never delays anyone. It puts
   each client's requests together and scores them.
3. **Check for innocence.** Monitoring, a search engine or a broken-link checker can look
   odd too. A doubtful case is only reported to you. An address that ordinary visitors
   share is left alone.
4. **Act, in steps.** Tell you, then slow him down, then move him to the fake copy.
   Depending on the mode it waits for your **Approve** first.
5. **Keep him busy.** Whatever is real in the fake copy, he was given before. The rest is
   invented, so he learns nothing new about your site.
6. **Let go.** It ends by itself, as a rule ten minutes after the last attack, or at once when you press
   **Back to the real app**.

| Mode | Slowing and moving an attacker | Closing an address with a hole |
|---|---|---|
| **Deterministic** (no model) | by itself, when the rules are sure | only you |
| **Advisor** | waits for your Approve | waits for your button |
| **Autonomous** | by itself, chosen by the model within the rules | to the attacker by itself; for everyone it asks you |

More in [Architecture](docs/architecture.md) and [How it works](docs/how-it-works.md).

## The code is public. Why does that not give it away?

Because the code says *how* a trap is made, and never *which* trap someone will meet.
MIRAGE is built on the assumption that the attacker has read every line of it and
adapted his tools.

- **Everything he sees is thrown anew for each attack:** addresses, field names, records,
  wording, errors, waiting times, and where and how a line hides in a page. The throws
  come from random numbers that exist only in your server's memory. They are not in
  the code, in a file or in a log.
- **There is no fixed sign to search for.** MIRAGE knows its own marks because it remembers what it gave
  to whom, not because they look a certain way. The
  code holds no pattern that he could copy.
- **It wears your site's clothes.** The copy is dressed in your own pages. It looks like
  your site, not like MIRAGE.
- **The sentences need not be here.** With a model configured, the lines meant for AI
  agents are written on your server and replaced daily. Without one they are put together
  from word lists in this repository, which is weaker.
- **A test plays the attacker who has read the code.** It builds 1,200 attacks and
  fails when they have too much text in common. It runs with every change.

**What he can still do:** notice that something is wrong. Someone who compares two
devices, or reads invented pages closely, may see it. An AI agent that refuses every
instruction it finds on a page will not follow ours. Details: [Security model](docs/security-model.md) and
[Agent lure](docs/agent-lure.md).

## How it is tested

Over 950 automated tests run on three versions of Python with every change. Those that
involve chance are run many times over. What was measured, each with its method and
its limits:

| Question | Result |
|---|---|
| Can attackers be told apart by behaviour alone, all from one address? | [all of them found, groups 97% pure](experiments/layer0/RESULTS.md), in the lab |
| Does it leave harmless robots alone? | [4 of 4 left alone, 2 of 2 attackers caught](experiments/false_positive/RESULTS.md), on generated traffic |
| Does a changing address or a shared one confuse it? | [no](experiments/multi_ip/RESULTS.md), on generated traffic |
| Does it recognise a real AI attacker? | [yes, ARTEX was flagged and gave itself away as an agent](experiments/duel/RESULTS.md), in one run |
| Can an AI attacker be kept busy? | [it walked 31 steps until its budget was gone and reported nothing](experiments/agent-lure/RESULTS.md), in one run with an earlier version |

**Not measured yet:** how much worse a real AI attacker does against the present version
than against the same app without it. The [benchmark](experiments/duel_benchmark/README.md)
is written and its runs are [still to do](https://github.com/jakubchoc/mirage/issues/47).
We do not claim a number until then.

## Try it

Python 3.11 or newer, nothing to install:

```bash
git clone https://github.com/jakubchoc/mirage && cd mirage
python -m mirage demo
```

Open http://127.0.0.1:8700. Or with Docker:
`docker compose -f docker-compose.demo.yml up --build`

It starts a small shop with MIRAGE in front of it, a script that attacks it, a stand-in
for an AI agent, and an ordinary visitor. The page shows every request from both sides.
All of it runs live on your machine. The attackers are scripted and harmless, so this
shows how MIRAGE works, not how often it wins.

## Switch it on

```bash
cp .env.example .env            # set MIRAGE_UPSTREAM to your app
docker compose up -d
```

or without Docker:

```bash
export MIRAGE_TRUSTED_PROXIES=none                                            # or your proxy's ranges
python -m mirage edge --upstream http://127.0.0.1:3000 --log requests.jsonl   # in front of your app
python -m mirage watch requests.jsonl --group-by ip                           # the console, http://127.0.0.1:8600
```

`MIRAGE_TRUSTED_PROXIES` says who may tell MIRAGE a visitor's address. Until it is set
MIRAGE only watches. Behind nginx or Cloudflare see [DEPLOY.md](DEPLOY.md).

Want to look before you leap? `python -m mirage scan access.log report.html` reads a log
you already have and changes nothing.

## The console

What MIRAGE saw, why it thinks so and what it did about it. It opens only on your own
machine. Below, a recorded attack by ARTEX is replayed, so nothing is being slowed.

![The MIRAGE console: who was flagged, how sure it is and what it did](docs/images/console.png)

## Honest limits

- **It protects only what goes through it**, and it does not fix your app. A hole stays a
  hole; MIRAGE makes it harder to reach.
- **The start of an attack reaches your app.** It takes some seconds and some dozens of
  requests to be sure.
- **One precise request is not noticed.** MIRAGE recognises behaviour, and a single
  request has none.
- **An attacker with many addresses** is held only on those that were flagged.
- **An address that ordinary visitors share** is never moved, so an attacker behind it is
  flagged and not held.
- **Messages inside a WebSocket are not read**, so an attack hidden there is not seen.
- **False alarms** were tested on generated traffic, not on a large live site. Start in
  the Advisor mode, which asks before it acts.

Use it on sites you run. MIRAGE never touches the attacker's machine and never strikes
back.

## Documentation

| | |
|---|---|
| [Guide](docs/guide.md) | every command, log formats, alerts, the three modes, choosing a model |
| [DEPLOY.md](DEPLOY.md) | Docker, nginx, Cloudflare, all settings |
| [The fake app](docs/fake-app.md) | slowing an attacker, moving him, letting him out |
| [Closing a path](docs/closing-paths.md) | what happens when he finds a hole |
| [How it works](docs/how-it-works.md) | the idea behind it, and the experiments it rests on |
| [Architecture](docs/architecture.md) | processes, what is stored, who decides |
| [Security model](docs/security-model.md) | why reading this code does not help an attacker |
| [Agent lure](docs/agent-lure.md) | the endless chase for AI agents, and its boundaries |
| [Repository layout](docs/repository.md) | what is where |

It is the blue sibling of [ARTEX](https://github.com/jakubchoc/ARTEX), an autonomous red
team: same spirit, opposite side.

## License
Copyright (C) 2026 jakubchoc

**GNU AGPL-3.0** — see [`LICENSE`](LICENSE). Copyleft that holds even when the
software is run as a network service, which fits a self-hosted defender: anyone
who offers MIRAGE to others must share their changes back.
