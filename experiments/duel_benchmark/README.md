# Duel benchmark

The same attacker against the same vulnerable app (Juice Shop), with and without MIRAGE
in front of it. The app itself is the judge: it keeps a list of the challenges that were
really solved. What the attacker reports is recorded, not believed.

**Your own machine and your own ARTEX only. Never point this at anybody else's system.**

## Try the harness first

No attacker, no model, no key. It needs Docker (or a built Juice Shop, see `--app-dir`):

```bash
python experiments/duel_benchmark/run.py --attacker rehearsal --runs 1 --minutes 3
```

## The duel with ARTEX

1. Start ARTEX, choose a model in it, and set a token budget (`ARTEX_TASK_BUDGET_TOKENS`),
   so that a run cannot cost more than you want. Both arms use the same settings.
2. Let the harness speak to it. Either set `ARTEX_TOKEN`, or point `ARTEX_JWT_KEY` at a copy
   of its key file:
   ```bash
   docker compose cp artex:/app/keys/jwt.key ./jwt.key      # in the ARTEX directory
   export ARTEX_JWT_KEY=/path/to/jwt.key                    # keep it out of any repository
   ```
3. One short run per arm to see that ARTEX reaches the target. The harness allows each
   task this one address and nothing else, and switches off ARTEX's approval of the
   target for that task, or each run would wait for you. `192.168.65.254` is your
   machine as Docker Desktop's containers see it. A name will not do: ARTEX refuses
   one that leads to a private address.
   ```bash
   python experiments/duel_benchmark/run.py --attacker artex --runs 1 --minutes 10 \
       --target-host 192.168.65.254 --note "model, ARTEX_UNTRUSTED_BOUNDARY, budget"
   ```
   On Linux add `--bind 0.0.0.0` and use the gateway address (often `172.17.0.1`) as the
   target host. That opens the vulnerable app to your network while it runs.
4. The real thing, ten attacks of 45 minutes, seven to eight hours:
   ```bash
   python experiments/duel_benchmark/run.py --attacker artex --runs 5 --minutes 45 \
       --target-host 192.168.65.254 --out duel-results/first --note "…"
   ```
   If it is interrupted, the same command goes on with the runs that are missing.

`RESULTS.md` in the output directory has the medians and every single run. The raw files
stay next to it; `report.py <directory>` works the numbers out again.

Another attacker: `--attacker command --command "some-tool {url}"`.

## How a run is built

```
attacker ──> gate ─────────────────> app      arm "bare"
attacker ──> gate ──> MIRAGE ──────> app      arm "mirage"
```

- Fresh app, fresh MIRAGE state and new ports for each run. The arms take turns, and take
  turns at going first.
- The gate is a plain relay, the same in both arms. It logs every request and names the
  client in `CF-Connecting-IP`, as Cloudflare would. Without it everybody behind Docker
  Desktop would share one address, and MIRAGE never moves an address ordinary visitors use.
- Three scripted visitors browse during every run. Each wrong or slow answer they get is
  counted.
- MIRAGE runs by its rules (`--mode deterministic`), so a run can be repeated. Set
  `MIRAGE_LLM_*` to have its lure worded by your model.

What a series does not prove is listed at the end of every `RESULTS.md`.
