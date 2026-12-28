# Acting on an attacker: slowing him, and the fake app

## Making the decision real — the edge carries it out
`watch` decides; `edge` is the process that touches traffic. A cleared **slow**
crosses between them as an expiring directive in `~/.mirage/directives.db`, and
the edge then holds each of that client's requests for 8 s *before* it reaches
your app (two at a time; the rest are refused with 429), while everyone else is
untouched.

```bash
# tell the edge who may report a client's address, then it will act
export MIRAGE_TRUSTED_PROXIES=173.245.48.0/20,103.21.244.0/22   # your proxy's ranges, or: none
python -m mirage edge --upstream http://127.0.0.1:8099 --log requests.jsonl
python -m mirage watch requests.jsonl --group-by ip
```

The rules are narrow on purpose. A hold is issued only for a session that came
from exactly one address (`--group-by ip`), lasts until ten minutes after that
address's last hostile request — so replaying an old log holds nobody — and is
not issued when the address also shows normal traffic that is not simply the
lead-in to the attack (a NAT, an office proxy). The console says which of these
happened per actor, in words: *Slowed down … until 14:05 UTC*, or *Slow decided —
not enforced* and why. `edge --no-enforce` turns enforcement off.

Honest limits: the first seconds of an attack run at full speed (detection plus a
two-second hand-over); a slowed client looks slow, so requests the edge itself
held are marked in the log and never counted as evidence of innocence; and an
attacker spread across many addresses is flagged but not held.

## The fake app — a committed attacker stops talking to yours
An attacker cleared for **decoy** (a run of attack payloads, or overwhelming
enumeration) is held like any slowed client, and the edge also answers him itself,
from a fake app (`mirage/fakeapp.py`). Your app no longer hears from him.

- **What he gets:** pages, API records, a login that lets nobody in, and a
  forgotten configuration file whose password is a mark. If that password comes
  back from another address, the edge recognises it and prints `MARK REUSED`.
- **It looks like your site.** A page he has already seen is given to him again
  unchanged. A page he has not seen is made from the ones he has: your header, menu,
  styles and language, with the content in the middle invented. Records of your API keep
  their fields. So a person who was browsing your site a moment ago stays on it.
- **He learns nothing new.** Everything taken from your app is something this client was
  given before; two people behind one address do not get each other's pages. For this
  the edge keeps recent answers in memory, for at most an hour, never on disk. What your
  app marks `Cache-Control: no-store` is not kept, and `MIRAGE_FAKE_APP=off` keeps nothing.
- **Never the same twice.** This code is public, so whoever attacks you may have read
  it. Every attack therefore gets its own invented content, addresses, records and waiting
  times, and its own markup where there is no page of yours to go by, thrown from random numbers that exist only in memory.
- **It holds whoever comes.** A script that follows links finds new pages without end. A
  script that guesses addresses gets false finds, a different share in every attack, and
  cannot tell which. A script that tries stolen passwords spends them on a login that
  never works. The console shows how many requests each of them wasted and how long he
  waited.
- **An AI agent gets one thing more.** The pages carry a line people do not see and it
  does: what it needs is one more request away. Every step leads to another. Configure a model
  (`MIRAGE_LLM_*`) and it writes the wording, kept only on your server and replaced
  daily; without one it is put together from public word lists. An agent that refuses
  every instruction in web content walks past. See [docs/agent-lure.md](agent-lure.md).
- **The same narrow rules as slowing:** one address, a confidently hostile verdict,
  never an address that also shows normal traffic, `MIRAGE_TRUSTED_PROXIES`
  declared, your **Approve** in Advisor mode, and over ten minutes after his last
  hostile request.
- **He does not wander out.** In the fake app a script finds everything it asks for and so
  looks calm. He also waits there, so he scores lower; neither lets
  him out. While a program is at work there the hold goes on, for at most an hour after
  the last hostile request. A person sent there by mistake does not keep that pace, and
  is out when the ten minutes end.
- **A way out.** The console lists everyone **In the fake app**; **Back to the real
  app** ends it at once and keeps MIRAGE from sending that address there for a day.
  `MIRAGE_FAKE_APP=off` switches it off.

Honest limits: it is a stage set. What he creates is not there afterwards. Invented
pages mix texts he has read before, so a person who reads closely, or compares with
another device, can notice. An app that draws itself with scripts (React, Angular) keeps
its look, but data it asks for that he has not seen is invented or missing. An innocent visitor behind the same address whom MIRAGE
has not seen yet gets it too. `MARK REUSED` is printed by the edge and does not yet
show in the console.
