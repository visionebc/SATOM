# SATOM Sentinel — security correlation and autonomous response

Sentinel answers a question the rest of SATOM cannot: **what is actually
happening right now, across every layer at once?** It correlates attack
signatures, HTTP outcomes, appliance internals, the VM the appliance runs in,
the hypervisor under that, the backend behind it and vulnerability
intelligence — into single incidents that explain themselves.

**NAF block:** Observability — correlation and enrichment of the actual
state; its autonomous responses hand over to the Executor through the gate
order described below ([naf-alignment.md](naf-alignment.md)).

The console lives at `/sentinel`. Its in-product documentation page
(`/sentinel/docs`) renders the weight table, the action catalog and the
settings list **from the running code**, so those numbers cannot go stale the
way a hand-written copy does.

---

## 1. Two paths, and why the model is not in the middle

```
 SOURCES   WAF attack log: FortiWeb (GUI session), FortiADC (REST)  ·  traffic log (HTTP status)
           fleet metrics collectors           ·  Proxmox / ESXi provider
     │
     ▼
╔═══ HOT PATH — deterministic, always runs ══════════════════════════════════╗
║ normalize ─► enrich ─► correlate ─► baseline ─► score ─► incident ─► policy ║
║    raw       context    window     median/MAD  integer   absorb     gates   ║
╚════════════════════════════════════════════════════════════════════════════╝
     │                                                    │
     │                                                    ▼
     │                                       proposals (never executed here)
     ▼
╔═══ COLD PATH — AI, asynchronous, optional ═════════════════════════════════╗
║ incident ─► local model ─► JSON opinion (closed enum) ─► incident.ai_json   ║
║ no tools · no network of its own · no credentials · cannot change a score   ║
╚════════════════════════════════════════════════════════════════════════════╝
```

The obvious design puts the language model in the middle, where it would
"help". It is not there, for one reason: the number produced by this pipeline
gates changes to a production firewall, and that number has to be reproducible
line by line during the post-mortem that follows the one time it was wrong. A
component whose output is sampled from a distribution cannot be. It also fails
in the worst possible moment — a flood, a saturated node — which is exactly
when the hot path must still work.

**What survives an AI outage:** detection, correlation, scoring, evidence,
gating, history. **What is lost:** the narrative. That asymmetry is the design.

---

---

## 2. Flow diagrams

The same four drawings are rendered as scalable SVG on `/sentinel/docs` §2, and
the decision ladder there is **generated from `actions.GATE_ORDER`** rather than
drawn beside it. A picture of a decision chain is the easiest artefact in a
repository to leave behind: nothing fails when it and the code disagree, and the
person reading the picture is the one who finds out.

### 2.1 Reference architecture

```
 SOURCES (read-only)          ┌──────────────────────────────────────────────┐
 ┌───────────────────┐        │ HOT PATH — deterministic, always runs        │
 │ FortiWeb attack   │        │                                              │
 │   log (GUI sess.) │        │ normalize → enrich → correlate → baseline    │
 │ FortiWeb traffic  │  ┌───┐ │            → score → incident                │
 │   log (HTTP class)│─►│col│►│                                              │
 │ fleet metrics     │  │lec│ │ no model · no credential that writes         │
 │ Proxmox / ESXi    │  │tor│ └───────────────┬──────────────────┬───────────┘
 └───────────────────┘  └───┘                 │                  │
                                              ▼                  ▼
                              ┌───────────────────────┐  ┌────────────────────┐
                              │ PostgreSQL            │  │ VictoriaMetrics    │
                              │ 14 sentinel_* tables  │  │ 127.0.0.1:8428     │
                              │ events · incidents ·  │  │ 396 days raw       │
                              │ evidence · actions ·  │  │ loopback only      │
                              │ policies · trust ·    │  │ baselines and the  │
                              │ windows · CVE mirror  │  │ evidence windows   │
                              └───────────┬───────────┘  └────────────────────┘
                                          │
                 ┌────────────────────────┴───────────────────────┐
                 ▼                                                ▼
   ┌───────────────────────────┐              ┌────────────────────────────────┐
   │ CONSOLE /sentinel         │              │ COLD PATH — the model          │
   │ web worker may only move  │              │ incident → local LLM → JSON    │
   │ a row to "queued"; it     │              │ opinion (closed enum)          │
   │ never touches an appliance│              │ no tools · no credentials      │
   └────────────┬──────────────┘              └────────────────────────────────┘
                ▼
   ┌──────────────────────────────────────┐        ┌────────────────────────┐
   │ RESPONSE RUNNER                      │        │ FortiWeb               │
   │ satom-responder.timer, every 60 s    │───────►│ ip-list member         │
   │ gates → preflight → apply → re-read  │        │ geo country-list member│
   │       → judge → expire               │        │ policy → profile       │
   │ the ONLY component with a credential │        └────────────────────────┘
   │ that writes enforcement              │
   └──────────────────────────────────────┘
```

### 2.2 Processing — one attack-log row to one proposal

```
COLLECT ─► NORMALIZE ─► ENRICH ─► STORE ─► CORRELATE ─► BASELINE ─► SCORE
  rows      one shape    trust     event    5 layers     vs median   0…100
                         window             T-60s…T+5m   and MAD
                         asset                  ▲            ▲
                                                └── reads ───┘
                                                 VictoriaMetrics
                                                      │
                                    ─► INCIDENT ─► PROPOSE (closed catalog)
                                       absorb or     never executed here
                                       open new
```

A layer that could not be measured stays **`unknown`**. It never becomes
"no impact": on a page the two look identical and they mean opposite things.

### 2.3 Decision — the gate chain

```
                    proposed action + live incident
                                  │
   1 catalog ─────────────────────┼──► refuse: no blast radius, no ceiling, no undo
   2 kill_switch ─────────────────┼──► refuse: response engine disarmed, or delegated to a peer (§9e)
   3 protected_network ───────────┼──► refuse: our own address space
   4 trusted_source ──────────────┼──► refuse: authorised activity
   5 maintenance_window ──────────┼──► refuse: work we scheduled
   6 policy_exists ───────────────┼──► refuse: nobody decided anything here
   7 policy_enabled ──────────────┼──► refuse: disabled means stopped
   8 level ───────────────────────┼──► refuse: proposal for a person (valid outcome)
   9 confidence ──────────────────┼──► refuse: below THIS action's own floor
  10 ttl ─────────────────────────┼──► refuse: it would not expire on its own
  11 circuit_breaker ─────────────┼──► refuse: hourly budget spent
  12 executable_mechanism ────────┼──► refuse: hand-off — a person applies it
  13 mechanism_verified ──────────┼──► refuse: specification, not a transport
                                  ▼
                    queued for the response runner
                                  │
              ... and all thirteen again, at execution time,
                  in a different process, under that moment's state
```

### 2.4 Response, verification and rollback

```
 queued ─► gates re-evaluated ─► preflight (ask the DEVICE) ─► apply ─► re-read
                                          │                              │
                          "the profile does not reference the            ▼
                           Sentinel list" ⇒ refuse. A member      wait the effect
                           on an unreferenced list returns 200,   window, compare
                           counts up, and blocks nothing.         source volume
                                                                        │
                        ┌───────────────┬────────────────┬──────────────┘
                        ▼               ▼                ▼
                   effective        unknown         ineffective
                   → mitigated    no prior data     escalate — and
                                  → never "success"  never retry

 ROLLBACK — two independent timers, redundant on purpose
   appliance  : action=block-period   lifts even if SATOM is dead
   Sentinel   : TTL deletes the member, and runs even with the kill switch off
```

## 3. Correlation

The unit of correlation is the **topology**, not the log. `sentinel_topology`
binds `appliance ↔ hypervisor target ↔ VM id ↔ node ↔ backends`, and with that
row in place resolving a window is a label join against the node's local
VictoriaMetrics.

A trigger opens a window `[T0 − pre, T0 + post]` (default 60 s / 300 s) and
every layer is read over loopback — **zero appliance calls**. During an
incident the device is by hypothesis already loaded, and a monitor that adds
round-trips then becomes part of the outage.

Each layer contributes its delta against its own hour-of-week baseline **plus
the lag** between T0 and the moment it moved. The lag is what carries
causality:

```
attack(SQLi) T0 ─► appliance CPU +2s ─► VM CPU +3s ─► disk I/O +3s ─► backend p95 +8s
```

That ordering is a chain. The same five readings with no ordering are five
coincidences, and `causal_chain` only scores when at least two layers moved in
sequence after T0.

> **A window extends into the future.** At the moment an incident opens, the
> `T0 + 300 s` half has not happened yet, so the first score is deliberately
> provisional. Every sweep re-correlates open incidents, which is what fills
> it in. An incident's score is expected to move for the first few minutes.

**Layers with no topology row report `unknown`, never `no impact`.** Those two
drive opposite operator decisions, and collapsing them is precisely how a
saturated hypervisor reads as a quiet one. `None` survives from the correlator
through the score into the incident's impact flags and onto the page.

---

## 4. Behavioural baseline — median and MAD, per hour of week

A security baseline is trained on data that *contains attacks*. With mean plus
standard deviation, one 8,500 req/s flood raises the centre and inflates the
spread, so the **next identical flood scores as less anomalous than the first**
— the detector desensitises itself with every incident it sees. The median is
unmoved by a minority of extreme samples and the MAD inherits that immunity.
This is the property that makes the number usable without a human curating the
training set.

168 buckets, one per hour of the week: 8,000 req/s at Tuesday noon may be a
sale; the same figure at Sunday 03:00 is not. It also keeps the output
arguable — *"17× the Tuesday-12h median"* is a sentence someone can dispute,
which is the point.

* MAD is scaled by 1.4826 so `k` keeps its sigma-multiple intuition on
  well-behaved series while staying robust on the rest.
* A **flat series** (MAD = 0) cannot produce an infinite deviation: the
  fallback is sign-preserving and capped, so an idle series can report "this
  changed" and never "this is the most anomalous event in the fleet".
* Buckets below the sample floor stay `learning` and **never fire**. An
  immature baseline that fires is a false-positive generator wearing
  statistics as a costume.
* A maintenance window with `freeze_baseline` **drops** its samples rather than
  learning them — otherwise an authorised pentest teaches the detector that a
  flood is normal.

Machine learning was considered and rejected for v1: an isolation forest
produces a score nobody can defend in a review, needs its own retraining and
drift monitoring, and would be a second non-deterministic component in a system
whose entire safety argument is reproducibility. Median/MAD costs one nightly
pass over a store that already holds 396 days raw, and every number it emits
can be recomputed by hand.

---

## 5. HTTP outcomes

**An HTTP status is not a vulnerability**, and nothing here pretends otherwise.
A 500 is a symptom that may come from an RCE, from a backend saturated by
volume, or from an ordinary bug. What the status carries is the *outcome* of
each attack request, and the two outcomes are opposites:

| pattern vs baseline | reading |
|---|---|
| 401 / 403 burst from one source | authentication attack — brute force, credential stuffing |
| many 404s over many distinct URIs | enumeration; reconnaissance, not exploitation |
| 403 dominant, from the WAF | **lowers** the score — the attacker is being stopped |
| 2xx on a request carrying an attack signature | **raises** it sharply — evasion suspected |
| 5xx surge behind the policy | backend impact: a crashed worker, or exhaustion |

A design that only counts attack events treats the third and fourth rows
identically. Telling them apart is what lets one evaded request outrank a wall
of successfully-blocked noise.

### Where the data comes from — measured, not assumed

The obvious source, `policy_status`, was probed live against **fortiweb12
(7.6.8) on 2026-08-20** and carries **no** response-class counters. Its full
field set is:

```
_id, app_response_time, client_rtt, connCntPerSec, httpPort, id, mode,
name, policy, protocol, server_rtt, sessionCount, status, vserver
```

An earlier draft of the collector read `http_2xx` / `http_5xx` from those rows.
Those names do not exist. The collector would have raised on every run — or,
had it defaulted them, published a flat line of zeros that reads on a chart
exactly like a quiet service.

The real source is the **traffic log**, reached by the same GUI-session path
`app.services.attack_log` recovered for the attack log:
`GET /api/v2.0/log/logaccess.traffic?log=tlog.log`. Probed live on the same
device: **HTTP 200, correct `results.payload` envelope**.

> ⚠ **Known limit.** fortiweb12/13 are a laboratory with no live traffic, so
> all three log endpoints returned **zero rows**. The endpoint is verified; the
> individual field names inside a traffic-log row are **not** — there was no
> row to read them from. The collector therefore accepts several spellings and
> **raises a message naming the keys it actually saw** when none match. It does
> not invent a value.

---

## 6. Vulnerability intelligence

Keyed on the signature, and **first on the CVE the device itself attached to
the entry** (`signature_cve_id` on a FortiWeb attack-log row). That is the
vendor's own statement about its own signature and is better evidence than any
local mapping table; `sentinel_signature_cve` is the fallback for entries that
carry none, kept as data so a wrong mapping is fixable without a release.

**EPSS and CISA KEV outrank CVSS.** CVSS scores how bad a vulnerability would
be if exploited; EPSS estimates whether it will be; KEV records that it already
has been. A 9.8 nobody exploits is a worse use of an on-call night than a 7.5
with a Metasploit module.

**The cross-check that reduces the most false positives** is CVE ∩ the product
the target actually runs (the `cpe` on a topology backend entry). An exploit
aimed at software nobody is running is noise, however severe the CVE — and when
no product is recorded the answer is *"could not check"*, never *"not
affected"*.

### The wall

Enrichment reads `sentinel_vuln` **and nothing else**. There is no HTTP client
reachable from the incident path, and a test asserts it rather than a comment
promising it.

A live per-incident lookup would tell a third party, in real time, exactly
which CVEs and signatures this fleet is seeing — a continuously updated map of
the customer's attack surface, exported as a side effect of defending it. The
latency argument is real but secondary; the disclosure argument decides.

`sentinel.vuln_sync_enabled` is a **separate switch** from
`sentinel.vuln_enabled`, and off by default, so "use vulnerability
intelligence" and "talk to the internet" stay two different decisions.
A mirror older than the configured horizon still enriches — old intelligence
beats none — and every incident it touches says it is stale.

---

## 7. Scoring

Deterministic arithmetic over measured evidence. The AI layer may disagree with
the result in prose; that disagreement is displayed, not resolved in the
model's favour.

Weights live in `scoring.WEIGHTS` as data, so a change is a one-line diff a
reviewer can see and the published table is *rendered from the same dict*. Each
factor applies **at most once per incident** — enforced structurally, because
an "add points per matching event" loop is how a flood scores 4,000 and every
incident collapses into the same band.

### Negative factors are half the value

Most scoring designs only add. These subtract, and the subtractions are what
make the number usable:

| factor | why it subtracts |
|---|---|
| `waf_blocked` | The appliance stopped it. A thousand blocked SQLi attempts is a WAF doing its job; paging someone for it teaches them to ignore the console. |
| `not_vulnerable` | The CVE does not affect what the backend runs. |
| `trusted_source` | An authorised scanner produces a **byte-identical** log to an intruder. Only context separates them, so context outweighs any single positive factor. |
| `maintenance_window` | Surprise was expected here. |
| `baseline_immature` | Behaviour could not be judged, so claim less. |

Bands: `< 40` observe · `40–69` investigate · `70–84` recommend · `85+`
eligible for a pre-authorised action.

---

## 8. Incidents

Identity is `(device, source, attack family)`, not a timestamp. While its
window is live an incident **absorbs** matching events instead of opening a
sibling. Without that a 60-second flood produces thousands of incidents and the
console becomes the log it was built to replace.

* **Evidence is rebuilt, never appended** on a re-score — the first
  correlation's numbers sitting beside the fifth's leave an operator unable to
  tell which sentence describes now. The timeline is the opposite,
  append-only, because a history that is rewritten is not one.
* **Every evidence row carries the value AND the baseline.** "CPU is high" is
  an assertion; "CPU 91% against a Tuesday-12h median of 22% (4.1×)" is
  evidence, and only the second can be argued with.
* **`false_positive` is a terminal state of its own**, not a flavour of
  `closed`, and the reason is mandatory. Closing a real incident and dismissing
  a false one are different facts about the detector; folding them together
  destroys the only signal available for tuning it, and a dismissal with no
  cause is a silent vote to keep generating the same alert forever.
* The false-positive **rate is computed over closed incidents only** —
  including open ones would make the metric improve whenever an operator falls
  behind.
* Historical similarity is **structural** (family, source, device, policy), not
  text similarity over an AI narrative: matching on prose would make history a
  function of what a model happened to write, which is not a property of the
  attack.

---

## 9. Response

**Three mechanisms execute, one is a hand-off.** Every one of them was
captured from fortiweb12 (FortiWeb 7.6.8) on 2026-08-20 by running it against
the appliance and reading the result back — not from the reference manual.

| action | mechanism | captured |
|---|---|---|
| `block_ip` | `POST waf/ip-list/members?mkey=…` `{type: black-ip, ip}` | create list, add member, re-read (`sz_members` 0→1), delete member, delete list, zero residue |
| `block_country` | `POST waf/geo-block-list/country-list?mkey=…` `{country-name}` | create list, add `Andorra` → id 1, re-read row present, delete, delete list, zero residue |
| `raise_protection` | `PUT server-policy/policy?mkey=…` `{web-protection-profile}` | read the original off `pol-root-wiki`, PUT a hardened profile, re-read matched, PUT the **captured original** back, re-read matched |
| `tune_signature` | hands the incident to `app.services.attack_carveout` | **no appliance write** — the draft lands in the existing exception flow and a person applies it |

The hand-off is labelled as one rather than counted among the unverified,
because the two answer different questions: *does the mechanism work* and *does
this engine execute it*. Collapsing them would either park a working hand-off
behind an appliance test it will never take, or let the runner try to perform a
device write that does not exist. Gate 12 refuses it by name, and the refusal
says where the work actually happens.

That distinction is not caution theatre. A sweep of this product's own
configuration surface on 2026-08-20 found **22 of 237 documented FortiWeb
routes answer `-20001 "invalid URL"`** — written from the reference manual,
never validated against a device. This module's own first draft was one of
them: it named `waf/http-access-limit` as the mechanism for `rate_limit_ip`,
and that route does not exist on this firmware.

### `rate_limit_ip` was withdrawn, not left pending

FortiWeb has no per-address rate limit. What it offers is flood-prevention
rules whose thresholds apply to **every client of a profile**. Keeping the
entry would have advertised a blast radius of one source while the only
available mechanism has a blast radius of every client. An action that cannot
be built is not a roadmap item on a live console — it is a lie with a button
next to it. The orphan policy row an earlier release created is pruned, unless
actions reference it, in which case it stays so its audit trail survives.

### The chain, and the precondition that decides everything

A server policy does not name an IP list. It names a profile, and the profile
names the list:

```
server-policy/policy .web-protection-profile
  -> waf/web-protection-profile.inline-protection .ip-list-policy
       -> waf/ip-list
            -> waf/ip-list/members?mkey=<list>
```

So **adding a member to a list no profile references blocks nothing.** The POST
returns 200, `sz_members` counts up, and the console would show a green
"applied" badge while the attacker carried on. That is the `ca-group` defect
this product already shipped once — an object created, valid, and bound to
nothing — one level further up.

Therefore the transport **re-reads the profile off the device before every
apply** and refuses with an actionable reason if the reference is absent. And
the incident path never creates or binds anything: arming a policy is a
separate, human-triggered operation on the Context page. An agent that binds
its own enforcement point is an agent that can widen its own authority.

### Two traps the geo capture exposed

**A wrong child path is not an error.** `GET waf/geo-block-list/members?mkey=X`
answers **HTTP 200 with the parent object** — the list record itself, complete
and successful-looking — instead of 404. Code that checked only the status code
would "verify" a write against an endpoint incapable of holding it. The real
child collection is `country-list`, and `_child_rows()` treats anything that is
not a list as no rows.

**This appliance does not take ISO country codes.** The member key is
`country-name` and it wants a full name: `{"country": "Andorra"}` and
`{"country": "AD"}` both answer `errcode -7950 "The country name is empty or
wrong."` So the source country is stored **verbatim** as the device reported it
(`srccountry`, in a 64-character column — it was 8, which both mislabelled the
source as `United S` and destroyed the only value the block mechanism accepts),
and the transport refuses a value that is three characters or shorter with a
reason instead of guessing an expansion. Sentinel does not invent the string it
is about to hand back to a firewall.

**`raise_protection` has no device-side timer.** A blocked address expires by
itself because the list carries `block-period`; a profile binding does not. So
its undo is a *write*, the previous profile is read off the device before the
change and carried in the handle, and rollback **refuses an empty binding** —
unbinding the profile would strip protection from every client of that policy,
which is worse than the state being undone. The target must be named by a
person in Settings → Sentinel → *Hardened web protection profiles* and must
already exist on the appliance. Sentinel does not author protection profiles,
and it does not choose which one your clients sit behind.

### Applied is proved by re-reading, never by the status code

`policy.scripting.text` on this product answers **200** with
`"Scripting doesn't contain any event."` A 200 is a receipt, not an outcome. So
every write is followed by a read of the object it claimed to change, and a
device that accepts a member and stores nothing is recorded as a **failure**.

### Two separate verdicts: applied, and effective

`applied` means the rule is on the appliance, re-read from it. `effective`
means the attack volume from that source actually fell. They fail differently,
and a rule that is present and useless is exactly the case that must escalate —
invisible to a check that only confirms the write. An action judged
`ineffective` moves its incident back out of `mitigated` (an incident marked
mitigated on an action that changed nothing is making a false claim) and is
**never retried**. Retrying the thing that just did not work, harder, is how an
automation turns a bad minute into a bad hour.

With no events in the window before the action there is nothing to compare
against, and the verdict is `unknown` — never `success`. "We do not know" must
not render as a win.

### Gate order, and why it is this order

Fourteen checks, in this order, from `actions.GATE_ORDER` — the tuple the test
suite asserts a full pass through `evaluate()` emits:

1. **`catalog`** — an action type outside the catalog has no blast radius, no
   ceiling and no undo. There is nothing to reason about.
2. **`product`** — every device write in the catalog was captured on
   FortiWeb, through `FortiWebClient`. Since 2026-11-26 the sweep also reads
   FortiADC, so an incident can come from a product no mechanism was
   captured on; it is refused here, before anything else is weighed and long
   before a transport could send FortiWeb cmdb paths to an ADC. An unknown
   product (the device row is gone) is not refused here: there is no
   appliance to send anything to, and the runner already refuses it by name.
   `recommend()` reads the same coverage and offers *investigate* instead of a
   write the engine could never perform.
3. **`kill_switch`** — one setting disables everything, everywhere. It also
   refuses while response is delegated to a peer responder (§9e): the same
   gate, a second reason, so the chain stays fourteen gates.
4. **`protected_network`** — *before* trust, so our own address space stays
   unblockable even if somebody empties the trust list. An unparseable address
   counts as protected: cannot parse ⇒ cannot prove it is safe to block.
5. **`trusted_source`** — an authorised scanner produces a log byte-for-byte
   identical to an intruder's. Only context separates them.
6. **`maintenance_window`** — work we scheduled must not be answered by a
   firewall rule.
7. **`policy_exists`** — no row means nobody decided anything here.
8. **`policy_enabled`** — disabling has to stop the thing, not hide it.
9. **`executable_mechanism`** — a hand-off is drafted here and applied
    elsewhere; refusing it here lets the refusal name where.
10. **`level`** — below semi-automatic the action is a proposal for a person,
   which is a valid outcome and not a failure.
11. **`confidence`** — the floor belongs to the action: a country block does not
   borrow an address block's threshold.
12. **`ttl`** — the primary rollback is expiry.
13. **`circuit_breaker`** — a fleet-wide hourly ceiling, so a correlation bug
    during a flood exhausts a budget rather than a firewall.
14. **`mechanism_verified`** — 22 of 237 documented routes on this product
    answer `invalid URL`. A mechanism read from a manual is a specification.

Then, at execution time and in a different process, both again:

**Every gate re-run.** An action approved at 12:00 executes under 12:03's
state. In between somebody may have thrown the kill switch, opened a
maintenance window, or added the source to the trust list — each of which is a
person deciding *not this*. Trusting the verdict recorded at enqueue time
carries out a decision the world has since reversed.

**Transport preflight** — the appliance itself is asked whether it can enforce,
before anything is written.

Every gate returns a **reason**, and the reasons are shown on the incident.
"Sentinel did nothing" is not an acceptable console state; "did nothing because
the source is inside 10.0.0.0/8" is. Refused proposals are recorded too —
*"Sentinel wanted to do X and was refused because Y"* is exactly the record
needed to tune autonomy, and it is invisible if only permitted actions are kept.

**TTL is the rollback.** An undo that must itself succeed is not a rollback; it
is a second operation that can fail, attempted at the moment the first already
has. Expiry needs nothing to work.

`block_country` is capped at *recommend* forever: one mis-attributed source
address would take an entire market offline. An operator may set its policy to
autonomous; the engine still caps the effective level at the catalog ceiling.
Level 3 means *skip the approval step for a decision that was already
permitted* — never *permit more*.

### Where execution lives

The web tier can only move an action row to `queued`. `satom-responder.timer`
runs `satom-responder.service` once a minute, which re-checks the gates,
preflights, applies, expires and judges. A bug in a view — a double submit, a
crawler, a stray retry — can therefore at worst enqueue a request the runner
refuses on its own merits.

**It acts from one node only.** `tick()` reads
`pg_is_in_recovery()` and refuses on anything that is not the primary — with
`unknown` counted as not-primary, because a node that cannot say what it is
must not be the one writing enforcement rules. The read-only replica is *not*
the guard: leaning on it would turn a design error into a database error inside
the component that changes firewalls, and it would disappear the moment a
standby were promoted. A refusal that turns out to be a process bound to SQLite
(the config binds at import, before wsgi loads the `.env`, so a run from a bare
shell falls back to the development database) says so in those words, because
that tick would otherwise find nothing to expire and look like a clean pass.

**Expiry runs even when the kill switch is off.** This is the one asymmetry and
it is deliberate: disarming must stop *new* blocks, but if it also stopped
expiry, throwing the kill switch mid-incident would strand every live block
permanently — the safety control would cause the outage. Stopping is not
freezing.

TTL is enforced **twice**. The Sentinel IP list carries
`action=block-period`, so the appliance lifts the block by itself; Sentinel
also deletes the member when its own TTL comes due. The device-side expiry is
the one that matters, because it survives Sentinel being dead — precisely the
moment a stuck block would otherwise never be lifted.

One decision produces one row. The sweep re-proposes for every open incident
every three minutes; without deduplication on the live statuses, an incident
open for an hour would accumulate twenty identical proposals — harmless while
nothing executed, twenty firewall writes for one decision once something does.

---

## 9b. Operating modes — four names over the same knobs

The operator asked for named postures: *alert only*, *alert and block*, *high*,
*ultra high*. What was built is a **preset**, and the distance between those
two words is the whole design.

**There is no mode engine.** No gate, no scorer and no runner asks which mode
is active. A mode writes values for settings and policy rows that already
existed, and every one of them goes through the same coercion, the same clamp
and the same catalog ceiling a typed form goes through. A mode is therefore
incapable of producing a configuration an operator could not have typed — and,
more importantly, incapable of making the engine behave differently from what
the Response policy table shows.

The alternative — a `mode` flag consulted at decision time — would have created
a second place where autonomy is decided. Two places disagree eventually, and
the failure is silent in the worst possible direction: a page labelled *Alert
only* over a gate reading a flag that says otherwise.

**The mode is derived, never stored.** `modes.current()` compares the live
values against each preset and returns the first exact match, or `custom`. A
remembered label would survive a hand edit of any knob and go on claiming a
posture that is no longer configured; the page would render, the badge would be
there, and it would be wrong. Edit one value and the posture reads *Custom*
immediately, with the differing keys named — `modes.drift()` reports, per mode,
exactly which knobs stand between here and there.

| mode | kill switch | severity floor | `baseline_k` | actions/h | `block_ip` |
|---|---|---|---|---|---|
| Alert only | **off** | low | 6.0 | 6 | observe |
| Alert and block | on | low | 6.0 | 6 | semi-automatic |
| High | on | low | 4.0 | 12 | semi-automatic |
| Ultra high | on | **info** | 3.0 | 24 | **autonomous** |

`raise_protection` reaches semi-automatic from *High* upward; `block_country`
stays at **recommend in every mode including Ultra high**, because the catalog
caps it there and one mis-attributed source address takes a market offline.

**What no mode touches, in either direction:**

* `ai_enabled`, `vuln_enabled`, `vuln_sync_enabled`, `vuln_source`,
  `vuln_api_key` — **consent**. Whether this fleet's data leaves the node is
  not a sensitivity setting, and "be more thorough" must never quietly mean
  "start talking to a vendor".
* `protect_cidrs`, `hardened_profiles` — **containment**. These are what make
  Ultra high survivable. A preset able to widen them would be a preset able to
  remove its own safety rail.

`modes.FORBIDDEN` names them and `tests/test_sentinel_modes.py` fails a preset
that reaches one. The containment against an over-eager mode is not the mode:
it is the never-block list, the per-action TTL, the device-side block period
and the fact that an unverified mechanism executes nothing at all.

---

## 9c. Border corroboration — the layer the WAF cannot supply

The question this layer answers is not "was this bad?" but "**is this address
a real peer?**", and the WAF structurally cannot answer it.

FortiWeb reports the source of an attack. Which source depends on whether the
policy reads `X-Forwarded-For`:

| policy | what the attack log carries | what the FortiGate saw |
|---|---|---|
| reads XFF | the TRUE client | the CDN |
| does not | the CDN's own address | the CDN |

Both produce a plausible IPv4 address, and nothing in the log distinguishes
them. The border can, because a firewall only logs addresses that actually
opened a connection to it.

### The map is operator-entered, all of it

`sentinel_edge_map` ties one protected appliance to **analyzer, ADOM,
FortiGate and VDOM**. None of it is inferred. A guessed ADOM does not fail —
it queries somebody else's traffic and returns an answer-shaped result. An
empty `fortigate` means every device in the ADOM and an empty `vdom` means
every VDOM on it; both are legitimate (a single-VDOM firewall, a
single-customer collector) and both are printed in the scope line so the
operator can see how wide the question actually was.

Same contract as `sentinel_topology`: with no complete row the border layer is
**not evaluated**, never *clean*.

### Two factors, no penalty

| factor | points | when |
|---|---|---|
| `edge_corroboration` | +12 | the border logged this source in the window |
| `edge_multi_target` | +10 | it reached ≥ *scanning floor* distinct destinations |

`edge_corroboration` outweighs `host_anomaly` on purpose: it is the only
**independent** positive factor in the table. Everything else derives from the
same appliance's view of the same traffic.

There is no negative weight and there must never be one. An attack behind a
CDN is still an attack; the border's silence is a fact about addressing. A
penalty here would under-score every CDN customer, invisibly — the incident
would still look complete.

### The veto, and why it was built before the blocklist

`edge.blockable()` decides whether an address may enter a border blocklist.
With *Require border corroboration* on (the default) it refuses unless the
lookup **completed and found rows**, and it names which branch refused:
disabled, unmapped, failed, not consulted, or confirmed absent. Those send an
operator to different places, so the reason is asserted by the guards, not
just the boolean.

Refusing is the safe direction. Listing an unconfirmed address is inert at
best and, when that address is a shared egress, removes every legitimate
client behind it.

### The silence problem, and the button that solves it

A wrong ADOM, a wrong device name, a collector on a different clock and a
source the border genuinely never saw **all return zero rows**. Only the last
is an answer. Three defences:

1. `edge_tz_offset_min` is a **setting**, not an assumption — an hour of skew
   would otherwise be a permanent silent veto on every block.
2. `edge_slack_minutes` absorbs ordinary clock skew without widening the
   window enough to dilute the destination count.
3. **Test lookup** runs one live read and shows the raw device refusal, so the
   first operator with a real collector sees the cause instead of a feature
   that is quietly inert. That silence is how `metrics.vm_url` stayed
   unconfigurable in this product for months.

### Provenance

`edge.MECHANISM` names the JSON-RPC route. As of 2026-08-23 it has **not**
been proved against a live FortiAnalyzer — there is none in the development
fleet — so it ships as a specification and the console says so, exactly as
`actions.CATALOG` does for unverified response actions. The module is
**read-only**: a guard asserts no `set` / `update` / `delete`, and that the
one `add` (FortiAnalyzer's verb for *create a search task*) targets only
`logsearch`.

## 9d. IP blocking — the FortiGates, Cloudflare, and the feed

The corroboration above answers *may this address be listed?* This section is
what happens after the answer is yes.

Until 2026-12-22 the answer was only a published list. Now SATOM also enforces,
at the places an administrator chose: `sentinel/enforce.py` is the one door
(page, incident, API), and its rules are in the user guide (Administrator →
Security → IP blocking).

```
page / incident / API ── enforce.block ──> sentinel_block_entry + pushes "queued"
                                                      │
satom-responder.timer (1 min, primary) ── enforce.tick ┤
                         FortiGate: quarantine add_users / clear_users
                         Cloudflare: SATOM's own custom WAF rule in the zone
```

* **The web tier writes rows only.** `tick` is the only code that reaches a
  device: it applies, reads back, re-checks every 15 minutes and removes.
* **Only for a VIP.** `sentinel/vips.py` reads the virtual servers of FortiWeb and
  FortiADC and the FortiGate virtual IPs from the cache. A FortiGate VIP that maps
  to one of the others adds its outside address to it.
* **Both places expire the block themselves.** FortiOS takes the seconds;
  Cloudflare has no TTL on a rule, so the expression carries it:
  `(ip.src in {…} and http.request.timestamp.sec lt <epoch>)`.
* **Disarming stops new blocks, never a release or an expiry.**
* **Somebody else's ban stays theirs.** FortiOS replaces the expiry on a second
  ban, also of a permanent one, so the list is read first; a longer ban that was
  already there is marked `preexisting` and neither shortened nor lifted.
* **One rule per zone, found by its `ref`.** The zone's other rules are not
  rewritten. A clone of this SATOM starts with Cloudflare off, because two of them
  would fight over that rule.
* **Each place answers for itself.** The border map corroborates the FortiGate,
  the zone's own analytics corroborate Cloudflare; the same veto judges both.

The rest of this section is about the **feed**, which stays for a border SATOM
does not write to.

### The property this path gives up, and what replaces it

`block_ip` on FortiWeb uses `action=block-period`. **The appliance expires the
block itself, and that expiry survives Sentinel being dead.** A published list
has no device-side timer, so the obvious implementation — a job that rewrites
a file every few minutes — moves the TTL onto SATOM staying alive. If SATOM
dies, every block silently becomes permanent.

So the feed is **rendered from the database on every request**, filtered by
`expires_at`. There is no file in the serving path, therefore nothing in it
that can go stale, therefore a stopped publisher cannot serve an expired
address. What remains of the regression is stated rather than hidden: a border
that cannot *reach* this node keeps its last successful fetch, and those
entries freeze rather than expire. Every rendered body therefore carries
`generated_at` and `stale_after` in its header, so the artefact says so even
when it has been copied away from the product that made it.

| | `block_ip` (FortiWeb) | the feed |
|---|---|---|
| who enforces | the appliance | the operator's own deny policy |
| what SATOM writes | one IP-list member | one database row |
| who expires it | **the appliance** | `expires_at`, applied at render time |
| survives SATOM dying | yes | entries freeze at the last fetch |
| blast radius | one source on one policy | every FortiGate/VDOM reading the feed |
| autonomy ceiling | autonomous | **recommend, permanently** |

### The endpoint

`GET /sentinel/feed/<token>/blocklist.txt` — plain text, one address per line,
`#` comments. No login, because a threat-feed connector cannot log in; the
token in the path is the entire authentication, and it is a credential pasted
into a firewall by a person. Consequences that are all load-bearing:

* an **unset** token matches nothing, including a request that also omits it
  (`compare_digest("", "")` is `True`, so the emptiness check is the guard);
* a wrong token and a non-existent feed are both **404** — an unauthenticated
  endpoint that distinguishes them tells a scanner it found something;
* `Cache-Control: no-store` — a cached blocklist outlives its entries' TTLs,
  which is the exact failure this design exists to avoid;
* rotating the token has **no grace period and no second valid token**. A
  rotation that keeps the old URL working has revoked nothing and leaves no
  way to find which connectors still hold it.

### What can never be listed

Three checks the border veto cannot answer, applied on every listing:

1. anything that is not a **public unicast host** — loopback, RFC1918,
   link-local, multicast, reserved, unspecified. (`is_global` alone is not
   enough: `224.0.0.1.is_global` is `True`, because it asks "outside the
   private ranges", not "a host something could connect from".)
2. anything inside `sentinel.protect_cidrs`;
3. **anything at all, while `protect_cidrs` has a line that does not parse.**
   An unreadable never-block list is not an empty one, and the permissive
   reading of a broken protection list is *protect nothing* — the same
   argument that makes the access gate answer 503 rather than serve.

At `feed_max_entries` a new entry is **refused, never evicted**: dropping the
oldest live row silently unblocks an address still inside its TTL, and the
only telemetry would be traffic resuming.

### The release point

One click on the IP blocking page, immediate, reachable whether or not the feed
is enabled, the mirror works or the border is answering. It is **not a
delete**: the row is kept with who released it and why. *"Why was this
customer blocked last Tuesday"* is the question that actually gets asked, and
a list whose false positives vanish without trace cannot be reviewed for the
pattern that produced them. `incident_id` is `SET NULL` on delete for the same
reason inverted — cascading would make deleting an old incident silently
unblock an address that is still inside its TTL.

An operator may list an address the border refused, but only as an explicit,
**recorded** act: `override_by` and `override_reason` are two columns, and a
listing with no written reason is rejected. That escape hatch relaxes the
border veto only — the never-block list above is not overridable, because
there is no judgement available about our own infrastructure.

### The audit mirror

Optional, off by default, and pointed at a **separate repository** with no
default value. It must not be SATOM's own source repo: that one is mirrored to
a public host by the release tooling, so a blocklist committed into it would
disclose which addresses attacked which customer. The working copy also lives
outside `data/`, because the standby's `satom-ha-datasync` runs
`rsync --delete` over that tree and would wipe a git working copy mid-commit.

The mirror is best-effort by contract: it is the audit copy, the feed is the
enforcement path, and a mirror that cannot reach its remote never stops a
listing or a release.

### Provenance

Measured on 2026-12-22: the FortiOS quarantine on a FortiGate 8.0.3 build 253
(add, list, extend, clear, IPv6; `expiry` 0 is a **permanent** ban, so the client
refuses it), and the self-expiring rule on a Cloudflare Free zone (create, change,
delete, the zone's other rules intact; an expression over 4,096 characters is
refused). `tests/test_ip_blocking.py` and `tests/test_sentinel_blocklist.py` hold
the logic.

**Not measured:** the effect on real attack traffic, a FortiGate HA pair after a
failover, and a FortiGate reading the feed. `block_edge_ip` stays capped at
**recommend**: its reach is everything behind the FortiGate or the zone, so a
person decides.

## 9e. Delegation to a peer responder (VEYRS)

Two write-capable responders on one FortiWeb would race on the same list. When
VEYRS manages the same appliances it is the active responder: through
`PUT /api/v1/sentinel/coordination` (token with the explicit, **confined**
`sentinel_delegation` capability — that token holds nothing else and reaches
only this resource) it switches this Sentinel to alert only, then reads `GET`
back. *Response delegated to a peer responder* (`sentinel.response_delegated`)
is honoured by the kill-switch gate and by the response runner, and no mode
can clear it (`modes.FORBIDDEN`). Who asked, since when and through which
token is kept as a record next to the switch
(`sentinel.response_delegation`, outside the settings catalog so nobody edits
it by hand) and shown on the Sentinel console and in Settings → Sentinel:
"Response delegated to VEYRS since …, by …". The API never releases a
delegation: taking response back is a user administrator unticking that box
in Settings → Sentinel (audited as `sentinel.delegation_released`) and arming
the engine — a manual act, never an automatic failover. Expiry keeps running
while delegated, so blocks already applied are still lifted on time.

| Audit action | When |
|---|---|
| `api.sentinel_delegated` | The peer delegated (only when something changed; a repeat is not logged) |
| `sentinel.delegated` | A person ticked the switch by hand in Settings |
| `sentinel.delegation_released` | A person unticked it: response is back with this SATOM |

## 9f. Machine learning detections and the peer copy

FortiWeb trains and scores; Sentinel reviews (`services/sentinel/ml.py`). A
*Machine Learning* row carries its threat only in the message, so
`normalize._signature` names the rule *Machine Learning: <threat>* and the family
follows from it.

* **The reading** (`sentinel.ml.state.<appliance id>`) is what each parameter's model
  knows. `answers` comes from the endpoint behind *Test Sample*: a model in use
  answers, one being built again returns `(null)` while the state still says Running.
* **Identity.** A row names its parameter by three ids. *Rebuild* on the FortiWeb gives
  a parameter new ones, so a detection the reading cannot name lowers the age limit of
  the reading from a day to an hour.
* **The verdict** is on the event (`verdict`, `verdict_by`, `verdict_at`). An incident
  closes as a false positive only when every event in it has that verdict.
* **Teaching** posts FortiWeb's own exception and succeeds only when a read shows the
  value. The device returns stray bytes after it, different on each read.
* **The models of SATOM** see it through `ml.for_incident` (Sentinel's opinion, key
  `machine_learning` of the prompt, skill `sentinel-ml`) and the read-only tool
  `machine_learning` (Scout). Both read what is stored; neither asks the FortiWeb.
* **To VEYRS** (`veyrs_link.send_events`): events above a cursor (`sentinel_event.id`)
  go as raw rows plus the incident reference. The cursor moves only when VEYRS took
  them. A verdict is resent for a day while VEYRS does not know the incident.

## 10. The AI wall

`reason(incident) -> opinion`. The model receives a finished incident that
already has a score and evidence, and returns prose plus a recommendation drawn
from a **closed enum**. It has no tools, no network access of its own, no
credentials, and no writer to any field an operator reads as a measurement.

Its output lands in `SentinelIncident.ai_json`, stamped with the model name and
a **hash of the prompt**, so months later it is answerable: *what exactly was
this model shown when it said that?*

* A machine learning detection is asked about below `ai_min_score` too: it scores
  low by nature. The prompt then carries up to three values the client sent, redacted
  and labelled as data. A value that tries to instruct the model can bend its prose and
  nothing else: the closed enum and the absence of any writer are the wall.
* One pass stops at the first call the model host does not answer.
* Timeout, refused connection, malformed JSON, an out-of-enum recommendation:
  all produce `{"ok": False, "error": …}` and the incident carries on intact.
* A rejected value is stored **as the model literally wrote it** — tidying it
  up would misrepresent the one thing that field exists to record.
* `think: False` is sent on every call: qwen3 thinking models otherwise return
  an empty `content` with the answer in `thinking`, which turns a working model
  into a silent empty reply.
* When model and policy engine disagree, both are shown and **the policy engine
  stands**.

---

## 11. Data model

| table | holds |
|---|---|
| `sentinel_topology` | appliance ↔ hypervisor ↔ VM ↔ node ↔ backends (with CPE) |
| `sentinel_event` | normalised security events (raw), deduplicated by content; the operator verdict on a machine learning detection |
| `sentinel_baseline` | median / MAD / p95 per series per hour-of-week |
| `sentinel_anomaly` | measured deviations |
| `sentinel_incident` | the correlated scenario, its score breakdown and impact |
| `sentinel_incident_event` | append-only timeline |
| `sentinel_evidence` | one measured claim per row, with its baseline |
| `sentinel_policy` | what each action type is allowed to do |
| `sentinel_action` / `sentinel_action_result` | proposals, approvals, verification |
| `sentinel_edge_map` | appliance ↔ FortiAnalyzer ↔ ADOM ↔ FortiGate ↔ VDOM |
| `sentinel_block_entry` | the published border blocklist — **`expires_at` NOT NULL**; this table *is* the feed |
| `sentinel_trusted_source` | authorised scanners/monitors, **with expiry** |
| `sentinel_maintenance_window` | when surprise is expected |
| `sentinel_vuln` / `sentinel_signature_cve` | the local CVE mirror and its bridge |

Time-series data is **not** here. Rates, CPU, memory, throughput and HTTP
status counts live in the node's VictoriaMetrics; Sentinel queries them by
label at correlation time. A second copy per incident would re-open a decision
this product already paid for with a measurement (~875 B/sample in Postgres →
~450 GB at fleet scale).

> **Naming:** every table carries the `sentinel_` prefix because `baselines`
> was **already taken** in this product by an unrelated concept — a "combo"
> binding approved templates to a zone/line/department permutation
> (`app/services/baselines.py`). A behavioural baseline and a configuration
> combo share nothing but a word.

---

## 12. Collection

Sentinel adds two collectors to the existing fleet registry, so their cadence
is edited on the **same page** as every other collector — a second collection
settings page is how two cadence models drift apart.

| collector | reads | default |
|---|---|---|
| `http_status` | traffic log → response-class counts per policy | 5 min |
| `infra` | hypervisor API → VM + host metrics, via the topology map | 3 min |

`infra` talks to the hypervisor, never to the appliance. Cumulative counters
(`*_bytes_total`) are published **as counters**; the rate is derived by the
store, which handles the reset a VM restart causes — a collector-side delta
goes negative across that restart and becomes a nonsense spike exactly while
someone is reading the graph.

The hypervisor abstraction gained `vm_metrics()` / `node_metrics()` as an
**optional capability**: a backend that cannot answer raises, and the caller
reports the layer as *unknown*. Proxmox is implemented (`cpu` arrives as a
fraction 0–1 and is scaled — forwarding it unscaled would put `0.88` on an axis
labelled `%`, and 0.88% reads as an idle machine at the moment it saturates).

### Attack-log sources: FortiWeb and FortiADC

Both are read through one door, `app.services.attack_feed.recent(appliance)`,
which only picks the reader by product. The pipeline and Path Diagnostics'
WAF rung call it; neither knows which product wrote a row, because both
readers return the FortiWeb vocabulary (`rel_time`, `main_type`, `sub_type`,
`signature_id`, `policy`, `src` …). It sits outside both products on purpose:
the FortiWeb reader may not import ADC code and the ADC reader may not import
FortiWeb code (`tests/test_product_separation.py`).

FortiADC (`app.services.adc_attack_log`, measured on 7.6.7 and 8.0.4,
2026-11-26) closes three traps, each of which returns a well-formed EMPTY log
instead of an error:

| trap | what it looked like | what the reader does |
|---|---|---|
| `POST /api/log_report/logs` without `action=add` first | `finished: 1`, zero rows | always `add`, then `server`, polling while `finished: 0` |
| a fresh login per call | zero rows on about every other read | ONE client carries the settings read, the clock, `add`, `server` and the polls |
| attack logging off (the factory default) | zero rows for ever | reads Log Setting › Local first and raises, naming the switch |

FortiADC writes only `date` + `time`, in the appliance's own timezone. The
reader derives `rel_time` from the appliance's clock (`/api/system_time_manual`)
against UTC, rounded to 15 minutes, so an entry's dedup identity is the same on
every sweep.

---

## 13. Running it

**Configuration is a full section: `Settings → Sentinel` (`/settings/sentinel`).**
Every knob sits next to the pipeline it configures, the scoring weights are
rendered from the live table, and the page carries ten runnable
demonstrations — the same ten scenarios the test suite asserts on, pushed
through the real scorer and the real policy gates at the moment the button is
pressed. Nothing is written and no device is touched; the gate audit reads the
installation's live kill switch, policy rows and hourly budget, so what it
shows is what would happen there, that day. Use it to watch a weight change
move a scenario across a band before trusting it with production traffic.


| scheduled action | cadence | cost |
|---|---|---|
| `sentinel_sweep` | every 3 minutes | reads appliances; skips maintenance |

The **on-demand** sweep is not that action. `Run sweep now` opens a picker
of the appliances a sweep reads — the pipeline's `SWEPT_KINDS`: FortiWeb, and
since 2026-11-26 FortiADC, whose WAF attack log is read over REST
(`app.services.adc_attack_log`, through the neutral `attack_feed`) — and
starts a JOB
in the shared ledger rather than sweeping inside the request. It used to be
synchronous: one gunicorn worker held for as long as the slowest appliance
took, no progress anywhere, and a browser that gave up left a sweep running
that nobody was told about. Devices are still swept one at a time on
purpose — turning ninety reads into ninety simultaneous sessions is how a
monitoring tool becomes part of the outage it was watching. Selecting
nothing means every eligible device, which is what the button always did.

| `sentinel_baseline` | nightly | reads the local TSDB only — no device |
| `sentinel_vuln_sync` | daily | the only outbound component; inert until switched on |

Three actions rather than one, because folding them together would mean an
operator who wants nightly baselines also gets a daily outbound call — exactly
the coupling the separate switch exists to prevent.

All three are part of `satom execute seed actions`, so a fresh install gets
them and `satom diagnose install` reports their absence rather than leaving a
module that has every table, page and gate and silently never opens an
incident.

Two systemd units carry the rest:

| unit | cadence | what it does |
|---|---|---|
| `satom-responder.timer` | every 60 s | applies queued actions, judges effectiveness, **expires TTLs** |
| `satom-metrics.service` | continuous | the local VictoriaMetrics the baselines read |

`satom-responder.timer` is **not optional once anything has been armed**. It is
inert while the kill switch is off — a tick with nothing to do prints
`{"expired": [], "applied": [], "judged": [], "armed": false}` — but expiry
lives in that tick, so a node without it can hold a live block that nothing
will ever lift. The console reports its absence rather than leaving it for
someone to discover when a block never comes off.

A sweep that **ran** is `ok` even when devices errored; failures ride in the
log. An action that goes permanently red because one appliance is unreachable
teaches operators to ignore the colour, which is worse than the outage. Every
sweep writes `satom_sentinel_up` and per-stage counters, so "the pipeline
stopped" and "the pipeline ran and found nothing" are different pictures on a
graph rather than the same flat line.

### Bringing a new installation up

1. Map each appliance to its VM and hypervisor node under
   **Sentinel → Context**. Until then the VM and host layers report *unknown*.
2. Let collection run, then recompute baselines. The console shows how many
   buckets are usable; behavioural factors mean nothing before that.
3. Register scanners and monitors as trusted sources, **with expiry dates**.
4. Populate the CVE mirror — sync if outbound is permitted, otherwise by hand.
5. If you intend to enforce, arm the specific policies under
   **Sentinel → Context** — separately for address blocking and for country
   blocking, because those are decisions about one attacker and about a whole
   market. For `raise_protection`, name the permitted hardened profiles in
   **Settings → Sentinel**; with that field empty the action can never run,
   which is the correct default.
6. Enable `satom-responder.timer`. Without it nothing expires.
7. Leave the response engine disarmed (Settings → Sentinel → *Response engine
   armed*) until the incident stream has been reviewed by a human for long
   enough to trust it. The roadmap gate for level 3 is thirty days of
   supervised level-2 operation without an incorrect action — a date, not an
   opinion, and not something a release can shorten.

---

## 14. Verification

* `tests/test_sentinel_scenarios.py` — the ten scenarios from the design brief
  as reproducible fixtures, plus the claims they rest on.
* `tests/test_sentinel_pages.py` — every page renders with real data, and says
  the right thing: an unknown layer as *unknown*, a refusal with its reason,
  the model's output labelled as opinion.
* **25 mutations, 25 kills.** Each breaks one load-bearing claim — the kill
  switch, the protected-network gate, the mechanism-verified gate, MAD
  robustness, trust expiry, the `false_positive` reason requirement, KEV over
  CVSS, the settings clamp, the docs page rendering live weights. A guard that
  does not bite is decoration.

Two of those mutations survived the first pass, and **both were holes in the
tests rather than in the code** — both on the negative-factor claims. Scenario
10 asserted only "score below the band", which a weight flipped from −12 to
+12 still satisfied; and the evasion test compared a 200 against *denied*
requests, so it passed on the strength of `waf_blocked` alone and stayed green
with the evasion weight deleted entirely. Both were rewritten to isolate the
claim they are actually making.
