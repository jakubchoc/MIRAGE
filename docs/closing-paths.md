# Holes: noticing one, and closing the path

## Closing a path — taking a hole away until it is fixed
When a hole is being used, the fastest safe move is usually not a patch but to
take the path away. A closed path is answered `503` by the edge, without the app
being contacted, until it expires or you reopen it. It has two reaches:

- **Only for the attacker** — every address MIRAGE links to him is refused;
  everyone else keeps using the path. For a business that cannot afford to take
  the path down, this is the one to reach for first.
- **For everyone** — nobody reaches the path. The sure one, and the one that
  costs you the path while it lasts.

```bash
python -m mirage close /api/orders --attacker 203.0.113.9 --reason "SQL injection in ?id"   # only him
python -m mirage close /api/orders --minutes 30 --reason "SQL injection in ?id"             # everyone
python -m mirage close /admin --subtree          # /admin and everything beneath it
python -m mirage close /api/orders --propose     # close nothing: file a proposal for the console
python -m mirage closures --history              # what is closed or proposed now, and what was
python -m mirage reopen /api/orders              # or "Reopen now" in the console
python -m mirage reopen /api/orders --attacker 203.0.113.9   # only that attacker's closure
python -m mirage reopen --all                    # everything, at once
```

**"The attacker" is all of his addresses, not the one you named.** Name one
address (or several) and `watch` keeps the closure on the rest of him: another
flagged session that behaves as the same actor, and any flagged address that goes
after the same closed path — whichever address he moves to. Each address added
is announced, shown on the closure, and lifted with it by one **Reopen now**. An
address that also carries normal traffic (an office NAT) is never added. This
needs what slowing needs: `MIRAGE_TRUSTED_PROXIES` on the edge (so it knows who
the client is) and `watch --group-by ip`; without them the console says the
closure is **not enforced** rather than pretending.

Three things hold whoever closed it and in whichever mode:

- **Nothing is closed without you knowing.** Every closure is announced at once
  (terminal, and your webhook) and stays at the top of the console — why, until
  when, whether an edge is really enforcing it, how many requests from how many
  addresses it turned away.
- **You can undo it at once.** **Reopen now** or **Reopen all** in the console, or
  the command line; the edge stops refusing within about half a second. Left
  alone, a closure ends by itself — also when the console is down.
- **Your word stands.** A path you reopened is not closed again by an agent for a
  day, in that reach or a wider one; the console keeps it listed with **Close
  again**, so the switch works both ways for you. (Reopening an attacker's
  closure stops an agent closing the path to him or to everyone. Reopening a
  closure for everyone leaves an agent free to refuse the path to an attacker
  alone — that costs your visitors nothing.)

Who closes: you, always, in either reach. An agent only in **Autonomous** mode,
and then only to the attacker — closing a path for everyone stays your decision
unless you set `MIRAGE_AGENT_CLOSES=everyone`. In every other case its request is
a *proposal* in the console and nothing is closed until you press the button: a
proposal for one attacker offers **Close for the attacker** and **Close for
everyone**, next to **Dismiss**. The console's **Vulnerabilities**
page collects every closed, proposed and earlier path with how it was found
(which flagged actor sent what, and what the app answered), what the closure
turned away, and a rule-based suggestion for the fix.

What makes the lever safe to pull:

- **Only that path.** Closing `/api/orders` says nothing about `/static/app.js`,
  nor about `/api/orders/123` (close the subtree for that).
- **No spelling walks around it.** Routers disagree on whether `/api/orders/`,
  `/API/orders`, `/%61pi/orders`, `//api/orders`, `/x/../api/orders` or
  `/api/orders;v=1` are the same route, and MIRAGE cannot know which router is
  behind it. So a request is refused when *any* plausible reading of it is the
  closed path (`mirage/paths.py`).
- **Always temporary, always few.** At most an hour at a time (closing again
  extends it), never the root; at most 16 paths closed for everyone, and at most
  32 addresses in one attacker's closure (64 in all).
- **No client identity needed to close for everyone.** That closure is the same
  for every client, so it works before `MIRAGE_TRUSTED_PROXIES` is set. Closing
  a path to one attacker, like slowing him, does need it.
- **The attacker cannot aim it at someone else.** An address reaches a closure
  only through a session MIRAGE itself flagged, from an address reported by a
  proxy you declared; a header he sends, or a decoy link he gets a bystander to
  open, adds nobody. He also cannot tell the two reaches apart: the answer is the
  same `503`.

Honest limits: a closure is exact, so a *different* path that reaches the same
handler (a rewrite rule, `/api/orders.json`, `/v2/api/orders`) stays open until
it is closed too; only requests that pass through the edge are covered; closing a
path to the attacker knows him by his addresses, so a brand-new address gets its
first few requests through before it is flagged and added — against an attacker
with many addresses, or a hole that must not be touched even once more, close it
for everyone; and the
suggested fix is chosen by rule from the class of attack, not from your code.

## What the app answered — kept as a size, a time and a name
To tell that an attack got somewhere, MIRAGE looks at what your app sent back.
The edge writes three things about each response into the request log: `bytes`
(body size), `ms` (time taken) and `signs` — names of tell-tale patterns in the
body, such as `sql_error`, `stack_trace`, `file_content` or `secret_material`
(the full list is in `mirage/answers.py`).

```json
{"ts": 1797964115.7, "src": "203.0.113.9", "method": "GET", "path": "/api/orders?id=1%27",
 "status": 500, "ua": "sqlmap/1.7", "bytes": 512, "ms": 3.4, "signs": ["sql_error", "stack_trace"]}
```

The size also uncovers path guessing on apps that never say `404`. Many — single-page
apps above all — answer any unknown path with `200` and one stock page. When a
session asks for different things no app serves as a page (`/.env`, `/backup.zip`)
and gets a `200` of the same size for each, that is the stock page, and the sensitive
paths answered with it count as missing. An administrator reloading `/admin` never
asks for those, so he is not affected. This needs the edge's log; it does not see
through a stock page whose size changes every time or a redirect for unknown paths.

**The body itself is never written anywhere** — not a line of it. A response can
hold exactly what the attacker came for, and a defender that copied it into its
own log would be the next target. The Vulnerabilities page shows, per attacker,
how large and slow the app's answers were and which signs they showed.

Honest limits: a sign is a hint, not proof — an app that echoes input can be made
to print one. The edge marks a sign whose text was in the request itself
(`"echo": ["sql_error"]`), as sent or percent-encoded, but not input the app
decodes some other way. Only the first 64 kB of a text response is searched, and
only the edge's own log carries answers (a plain nginx access log does not).

## When an attacker finds a hole — MIRAGE notices, and asks or closes it to him
`watch` reads what the app answered to every request from a flagged attacker
(`mirage/holes.py`). An answer that shows the app *acted on* what it was sent is
a hole he has found:

| the app answered with | what it shows | finding |
| --- | --- | --- |
| database error text | his input reached a query | SQL injection |
| system file contents, key material | his input chose the file | file read |
| shell command output | his input reached a shell | command injection |

That is **confirmed** when the text was not in his own request and no visitor
gets the same answer on that path. Weaker evidence is only **suspected**: the
same signs when his request carried the text itself (the app may only be
repeating it) or visitors get it too (the page may just be broken), a bare stack
trace or debug page, or an attack payload answered with at least four times more
than the path ever sends a visitor.

**Then it gets a second look** (`mirage/skeptic.py`) — an attempt to explain the
finding away, the same adversarial habit as the false-positive verifier and as
ARTEX's retest. It asks one question the finder did not: *does the answer follow
his input?* His requests with special input got it; did his ordinary-looking
ones, or anyone else's? If they did, the page gives that answer to whoever asks —
an exposed or broken page, not his input at work — and the finding does not hold.

- **The rule** always looks, in every mode, with no model.
- **A second agent** looks too when a model is configured and the mode lets
  models speak (Advisor, Autonomous). It is the verifier's model
  (`MIRAGE_VERIFIER_*`), so it can be a different model from the analyst's, and
  it is told to argue the innocent case.
- **The model can only take away.** A finding the rule does not uphold stays not
  upheld whatever the model says, so a model that is wrong, or worked on, cannot
  get a path closed. No answer, or nonsense, changes nothing: the rule's check
  stands and the console says so.
- **It never reads the attacker's words.** The reviewing model is given counts
  and names from fixed lists — how many requests of which kind, statuses, sizes,
  which signs — never a path, a parameter or a payload. The requests under review
  cannot talk the reviewer out of the finding.

A finding that does not survive is still shown and still proposed, with the
reason; it is just never acted on without you. The same step asks the main model
to **write the fix** for the Vulnerabilities page. That prompt names the route
and the parameters only when visitors' own requests use them too; the text is
labelled as a model's ("it has not seen your code"), escaped, and decides
nothing. Without a model the rule-based fix stays.

What MIRAGE then does — the loop runs every two seconds:

| | Deterministic / Advisor | Autonomous |
| --- | --- | --- |
| confirmed, upheld by the second look, and his address can be named | a **proposal** in the console: *Close for the attacker* · *Close for everyone* · *Dismiss* | the path is **closed to him** (all his addresses, 15 minutes); you are alerted and *Reopen now* undoes it |
| suspected, or doubted by the second look, or nobody to name, or older than ten minutes | a proposal | a proposal |

In Autonomous mode it waits for the second agent before closing — at most twenty
seconds; a model that does not answer by then is not waited for and the rule's
check decides. In the other modes the proposal appears at once and the second
look is added to it when it arrives.

It never closes a path for everyone by itself, whatever `MIRAGE_AGENT_CLOSES`
says. An attacker can provoke a sign — a search page that repeats its input will
"print a database error" on request — so the most a forged sign can do without
you is close a path to the client that forged it. A doubt lowers a finding to
suspected and never hides it: otherwise an attacker could make a real hole
invisible by planting the doubt himself. It asks once per finding, keeps at most
8 of its own proposals waiting, and leaves alone what you reopened or dismissed.

`python -m mirage holes requests.jsonl --group-by ip` lists what it finds in a
finished log.

Honest limits: it sees only holes that answer loudly — a blind injection, a
login bypass, or stolen data that looks like a normal page leave no sign; it
reads only attackers the detector already flagged; an attacker who also browses
normally from the same address looks like a shared address, is not named, and so
gets a proposal instead of a closure; the second look has only the edge's log to
go on — it compares answers, it does not retest the hole itself, and with nobody's
ordinary request to compare against it upholds the finding and says what is
missing; input sent in a request body is not in the log; a hole on the front page can
only be reported, since the root is never closed. Tested live on localhost with
a demo shop, not yet against ARTEX.
