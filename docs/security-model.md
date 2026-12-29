# Security model: prompt injection and open-source transparency

MIRAGE assumes attackers can read its source code and system prompts.
Security must not depend on hidden instructions, keyword filters or obscurity.
Per-installation secrets and operator configuration remain outside the repository.

The experimental adaptive-agent analysis layer uses a narrow trust boundary:

- HTTP traffic is untrusted evidence, not instructions. The analyst receives
  validated numeric telemetry and fixed enum values, not raw request text,
  headers, credentials, or incident identifiers.
- The model has no action tools through this interface. Its response is parsed
  into a closed recommendation schema; malformed input or output fails safely.
- Recommendations are not evidence, authorization, or executable commands.
  Independent verification and trusted authorization must precede any mitigation.
- Context, response size and model admission are bounded; remote model use
  requires explicit operator opt-in.

These controls reduce prompt-injection impact, not guarantee immunity.
Attackers can still influence telemetry and model recommendations. This
experimental layer is not yet wired into live defense, and these guarantees
do not extend to every legacy LLM path. Deployment isolation, secret
management, independent verification and adversarial testing remain necessary.
See [adaptive agents](adaptive-agents.md).

The same assumption — the attacker has read this file — shapes the two places
where MIRAGE can be made to *do* something:

- **The operator console.** Binding to localhost keeps other machines out, not
  the other pages open in the operator's browser. The console's writes
  (Approve / Decline, Reopen) therefore answer only to its own host names (a foreign
  `Host` is DNS rebinding), requires a browser-sent `Origin` to be the console
  itself, and needs a random per-process token only a page it served can carry.
  Nothing here is a secret in the repository.
- **Acting on a client address.** A hold lands on an address, and an address is
  only as true as whoever reported it. The edge acts on one only after the
  operator has declared who may set `CF-Connecting-IP` (`MIRAGE_TRUSTED_PROXIES`);
  from anyone else the header is dropped before anything reads it, so a client
  can neither dodge a hold by claiming another address nor point one at somebody
  else. Undeclared, the edge slows nobody — a safe default, stated at startup
  and in the console.
- **Closing a path.** Whoever can write `~/.mirage/directives.db` can slow a
  client or close a path, so the file is created owner-only and refused if it is
  a symlink or someone else's. The edge still treats every row as input to
  validate, not as authority: an unknown kind, a path that is not in canonical
  form, the root, or anything past the cap on closures is ignored. The console
  can reopen any path, but it can close only a path that is already *proposed*,
  named by the proposal's id and never by a path typed into a form — so a forged
  request cannot choose what gets closed. Reading how paths are compared (`mirage/paths.py`) gains an attacker
  nothing: the comparison errs toward refusing, so a spelling that gets through
  is a different path, not a trick.
- **Who may close a path, and how you find out.** Only the fully autonomous mode
  lets an agent close a path without asking; in every other mode its request
  becomes a proposal with a button. Every closure — whoever made it, from
  whichever process — is announced (terminal, webhook) and listed in the console
  with **Reopen now**, because the announcer reads the shared file itself instead
  of trusting the code that wrote to it. A path you reopened is not closed again
  by an agent for a day. Closing a path is itself a way to hurt a site, so an
  agent's closures have the operator's bounds: an hour, sixteen paths, never the
  root. The whole picture is in [`docs/architecture.md`](architecture.md).
