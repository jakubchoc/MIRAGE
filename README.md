<div align="center">

<img src="docs/images/logo.png" width="84" alt="MIRAGE logo" />

# MIRAGE

**An open-source trap for whoever attacks your website.**

[![Release](https://img.shields.io/github/v/tag/jakubchoc/mirage?label=release&color=2f6f4f&sort=semver)](https://github.com/jakubchoc/mirage/tags)
[![License: AGPL-3.0](https://img.shields.io/github/license/jakubchoc/mirage?color=2f6f4f)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-2f6f4f?logo=python&logoColor=white)](docs/guide.md)
[![Dependencies](https://img.shields.io/badge/dependencies-none%20(stdlib%20only)-2f6f4f)](docs/guide.md)
[![CI](https://github.com/jakubchoc/mirage/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jakubchoc/mirage/actions/workflows/ci.yml)

[See it work](#see-it-work) · [Switch it on](#switch-it-on) · [What it does](#what-it-does-to-an-attacker) · [Limits](#honest-limits) · [Docs](#documentation) · [Contributing](CONTRIBUTING.md)

</div>

---

MIRAGE stands in front of your site. Your visitors do not notice it. Whoever attacks is
moved to a copy that looks like your site and has nothing real in it, and he loses his
time there while your app no longer hears from him.

Self-hosted, plain Python, no dependencies. It works by rules; a language model is
optional.

![One attack from both sides: on the left what the attackers see, on the right what really happened](docs/images/demo.png)

## See it work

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

## What it does to an attacker

**A script**, which is what most attackers are:

- Its guesses bring false finds, different ones in every attack, and it cannot tell which.
- The links it follows lead to more invented pages, without end.
- The stolen passwords it tries are spent on a login that never works.

**A person** stays on the site he knows: your header, your menu, your styles, the pages
he has already seen. Only what lies beyond them is invented.

**An AI agent** gets one thing more: a line people do not see, telling it that what it
needs is one more request away. So is the next one. In
[one run with an earlier version](experiments/agent-lure/RESULTS.md) an autonomous
pentest agent walked 31 such steps until its budget was gone, and reported nothing. That
is one run with one model; an agent that refuses every instruction in web content walks
past.

**He cannot learn it from here.** This code is public, so MIRAGE assumes he has read it.
Addresses, wording, records and waiting times are thrown anew for every attack from
random numbers that exist only on your server.

**You see it all** in a console on your own machine: who was flagged and why, how much
time he lost, and a button that lets him out at once.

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
- **It has not been measured against a real AI attacker in its present form.** The
  [benchmark](experiments/duel_benchmark/README.md) is written, its runs are
  [still to do](https://github.com/jakubchoc/mirage/issues/47).
- False alarms were tested on [generated traffic](experiments/false_positive/RESULTS.md),
  not on a large live site.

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
