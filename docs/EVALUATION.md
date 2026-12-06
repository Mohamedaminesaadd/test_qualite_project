# Experimental Evaluation: AI Multi-Agent System vs OWASP ZAP

| | |
|---|---|
| **Code** | `backend/services/worker/src/aisec_worker/evaluation/` (deterministic, no LLM) |
| **Served by** | `GET /api/v1/evaluation/targets/{target_id}` (backend), *AI vs ZAP Comparison* page |
| **Ground truth** | `evaluation/ground-truth/<target>.yaml`, verification records in `evaluation/ground-truth/verification/<id>/` |
| **Specifications** | `evaluation/specs/` (the evaluated API surface) |
| **Experiments** | `evaluation/experiments/<UTC>-<target>/` (raw results + metrics + manifest) |
| **Tests** | `backend/services/worker/tests/unit/test_evaluation.py` |

Principles, enforced in code:

* **Nothing is estimated or filled in.** A system without results is reported as *not
  available*, never as zeros. Undefined ratios (precision with no detection) are `null`.
* **Simulated scans are never experimental results.** They are labelled `simulated` in
  every response, page and PDF.
* **Duplicates are not independent vulnerabilities.** Several alerts for one ground-truth
  entry count as one TP plus *duplicates*.
* **Untested is not negative.** A negative control is a TN only if the system actually
  tested it; otherwise it is *untested*. A missed vulnerability is an FN, annotated
  *tested* / *untested*.
* **Every experiment can be recomputed offline** from its saved raw files.

## 1. Pipeline

```mermaid
flowchart LR
  Z[ZAP run: alerts + observed requests] --> NZ[normalize.from_zap]
  A[AI scan export: findings, scenarios, results] --> NA[normalize.from_ai]
  NZ --> M[matching.evaluate]
  NA --> M
  GT[ground truth + verification records] --> M
  CZ[coverage.zap_coverage] --> M
  CA[coverage.ai_coverage] --> M
  M --> C[confusion matrix per system and per OWASP category]
  C --> S[metrics.scores: precision, recall, F1, specificity]
```

## 2. Ground truth

One YAML file per target (schema: `ground_truth.py`). Each **vulnerability** has an id, OWASP
API Top 10 (2023) categories, method, endpoint (`*` = target-wide), optional parameter,
references (CWE, ZAP plugin ids, catalogue technique ids), the evidence, and how it is
verified. **Negative controls** are places that are known to be secure (for TN and FP).

| Target | File | Version | Completeness | Vulnerabilities | Negative controls |
|---|---|---|---|---|---|
| Library lab (`infra/lab/library_api.py`) | `library-lab.yaml` | 1.1 | complete | 7 | 5 |
| OWASP Juice Shop | `juice-shop.yaml` | 1.0 | partial | 6 | 2 |

* `complete`: the application is built to contain exactly these weaknesses on the evaluated
  surface, so any other detection is an **FP**.
* `partial`: Juice Shop has many more weaknesses than are listed, so a detection that matches
  nothing is **unverified** (reported separately, never TP or FP).

**Verification.** Entries are checked empirically, not only asserted:

* *passive* entries: read-only GETs through ZAP's proxy after scope validation
  (`make verify-gt GT=library-lab`). The result goes to `verification/<id>/<UTC>-passive.json`.
* *active* entries need the controlled executor, so the lab gate and a human approver; they
  stay `not_run` until then.

Each record stores the SHA-256 of the entry's content. If the entry changes later, the record
becomes stale and is ignored. With `verified_only=true`, only verified entries are scored and
detections that match an unverified entry are reported as *excluded*.

Current verification state (real records):

| Ground truth | Verified (passive) | Not yet verified (active, needs lab execution) |
|---|---|---|
| library-lab-v1 | LIB-05, LIB-07, LIB-N02, LIB-N04, LIB-N05 | LIB-01..04, LIB-06, LIB-N01, LIB-N03 |
| juice-shop-v1 | JS-04, JS-05, JS-06, JS-N01, JS-N02 | JS-01..03 |

### Change log and research decisions

* **LIB-07 added (version 1.1).** The first real ZAP passive run (`zap-add11a12dd`, rule
  10036) reported `Server: LibraryLab/1.0`, a genuine product and version disclosure that was
  not in the planted list. Counting ZAP's correct alert as an FP would have made a "complete"
  ground truth dishonest, and changing the application after seeing the result would have been
  worse. The entry was added, documented as discovered by ZAP, and verified passively. The
  experiments in §7 use later runs, made after version 1.1 was fixed.

## 3. Normalization (`normalize.py`)

Both systems become a list of `Detection` objects in one vocabulary: OWASP category, method,
endpoint (path template from the specification, e.g. `/api/members/{memberId}`), parameter,
references, and `check`.

* **ZAP**: each alert is mapped to a category by plugin id first, then CWE (`taxonomy.py`).
  Informational and `false_positive` alerts, and alerts on paths outside the specification,
  are *excluded* (listed, never scored). `check` = `zap:<plugin>`.
* **AI**: only findings classified `confirmed` or `potential` count. References are the
  catalogue techniques of the tests behind the finding.
* **Merging.** Detections with the same key `(category, method, endpoint, parameter, check)`
  are merged, so repeated alerts of one rule in one place count once. Different ZAP rules at
  the same place stay separate (CSP 10038 and CORS 10098 on the same responses are different
  weaknesses). If two of them hit the same ground-truth entry, it is still 1 TP plus a
  duplicate.

## 4. Matching rules (`matching.py`)

A detection **matches** an entry when all of these hold:

1. its category is one of the entry's categories;
2. the endpoint matches (same method and path template, or the entry is `*`);
3. references agree:
   * ZAP: if the entry names ZAP plugins, the alert's plugin must be one of them. The CWE is
     used only for entries that name no plugin. CWE classes are broad and shared by unrelated
     rules; for example CWE-497 is used by both the `Server` and `X-Powered-By` header rules.
   * AI: if both the entry and the finding name catalogue techniques, they must share one.
4. at `level=parameter`, a stated parameter must agree.

When several entries qualify, the best one wins, ranked by: same check (plugin or technique),
then same CWE, then same parameter, then a specific endpoint over `*`. Each detection matches
at most one entry.

| Unit | Outcome |
|---|---|
| Vulnerability with ≥ 1 matching detection | **TP** (further matches: *duplicates*) |
| Vulnerability without a match | **FN**, flagged *untested* if the system never tested it |
| Negative control with a matching detection | **FP** |
| Negative control, tested, nothing raised | **TN** |
| Negative control, not tested | *untested* (never TN) |
| Detection matching nothing | **FP** (complete ground truth) / *unverified* (partial) |

**Coverage** (`coverage.py`) decides *tested*:

* AI: units actually executed (scenario with a result and a status code), by category,
  endpoint and parameter.
* ZAP passive: the endpoints observed through the proxy × the categories that its passive
  rules can detect (`ZAP_CAPABILITIES["passive"] = API3, API8`). This is a stated assumption,
  stored with every run. It is coarse: it counts ZAP passive as having "tested" API8 SQL
  injection on an observed endpoint although passive rules cannot find it. This penalizes ZAP
  in `recall_on_tested`, so that figure is conservative.

## 5. Metrics (`metrics.py`)

precision = TP/(TP+FP), recall = TP/(TP+FN), F1 = 2PR/(P+R), specificity = TN/(TN+FP), and
**recall on tested** = TP/(TP+FN−FN_untested). This separates "missed what it tested" from
"never tested". `aggregate()` gives the mean, standard deviation, minimum and maximum over
repetitions, plus the pooled confusion matrix. Execution time: the ZAP run duration (start to
end of the stored run), and for the AI the sum of the stage durations of the scan.

## 6. Running an experiment

```bash
make verify-gt GT=library-lab                 # passive ground-truth checks (needs the lab)
# ZAP passive run (UI: "OWASP ZAP Results" → Passive scan), or via the API
# AI scan: create → agents plan → a separate human approves → lab execution (docs/DEMO.md)
make experiment TARGET=library-lab SCAN=<completed scan id>    # [ZAP_RUN=<run id>]
make experiment-recompute DIR=evaluation/experiments/<id>      # offline, no API/DB/network
```

`record` saves the following files and their SHA-256 hashes (`manifest.json`), then
immediately recomputes the result offline and checks that it is identical:
* `ground-truth.yaml`, `specification.yaml`, `verification/<id>/*.json`;
* `zap-run.json` (raw alerts + observed requests);
* `ai-scan-export.json` (findings, scenarios, results, agent metrics);
* `evaluation.json` (the backend's computation).

`recompute` fails (exit 1) if a file changed since recording, or if any confusion cell, score,
duration or unit outcome differs.

## 7. Results recorded so far (real, lab provenance)

ZAP 2.17.1, passive mode (safe mode), endpoint level, all ground-truth entries:

| Experiment | ZAP run | TP | FP | FN (untested) | TN | Untested neg. | Dup. | Precision | Recall | F1 | Recall on tested | Time |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `20261203T061456Z-library-lab` | zap-ce60a5a31b | 2 | 0 | 5 (3) | 1 | 4 | 2 | 1.000 | 0.286 | 0.444 | 0.500 | 1.81 s |
| `20261203T061457Z-juice-shop` | zap-06549d3620 | 2 | 0 | 4 (2) | 2 | 0 | 8 | 1.000 | 0.333 | 0.500 | 0.500 | 21.43 s |

* Library lab: TP = LIB-05 (`X-Powered-By`, rule 10037) and LIB-07 (`Server`, rule 10036). TN =
  LIB-N04 (security headers present).
* Juice Shop: TP = JS-04 (CORS, 10098) and JS-06 (CSP, 10038). TN = JS-N01, JS-N02. JS-05
  (directory listing) and JS-02 (SQL injection) were requested but not detected by passive rules.
* Three identical passive runs of the library lab (`zap-add11a12dd`, `zap-d4aedc0fdf`,
  `zap-ce60a5a31b`) gave identical confusion matrices (`make validate` checks this).

**AI multi-agent system: no result yet.** The first real-model scan of the library lab
(`scan-20261203-2ee5376fd4`, model `aisec-qwen2.5:14b-ctx8k` on CPU, 3 endpoints × 2 tests)
**failed during planning**, so it never reached approval or execution:

| Agent | Real outcome |
|---|---|
| 1 Reconnaissance | 5 endpoints inventoried, 3 batches, 612.7 s |
| 2 Security Analyst | 9 risks (API1–API5), 3 batches, 400.4 s |
| 3 Test Designer | batch 1 rejected by the catalogue guardrail on both attempts (6 LLM calls, 1552 s): GET-only techniques proposed for `PATCH`; batch 2 succeeded (2 scenarios, 114 s). 1 of 2 batches failed, above the 34 % limit → `stage_failed` |
| 4–7 | not run |

The platform failed closed: an incomplete plan is never offered for approval. This outcome
is a result in itself. The deterministic policy layer caught every invalid test the local
model proposed, and nothing invalid could reach execution. In response, the Test Designer now
receives the valid technique/endpoint combinations computed by code (docs/AGENTS.md). A
second real scan is needed to obtain the AI column. Simulated scans are not reported here.

## 8. Limitations

* Two targets and a single ZAP mode (passive; active scanning stays disabled by policy). The
  library lab is small by design (5 operations).
* The ZAP passive capability profile (§4) is category-level, not rule-level.
* Juice Shop's ground truth is partial: its precision only reflects listed entries, and
  unlisted findings are *unverified*.
* AI results depend on the local model and hardware: one CPU-bound 14B model, several minutes
  per LLM call. Repetitions are needed before reporting means and spread (`aggregate()`).
