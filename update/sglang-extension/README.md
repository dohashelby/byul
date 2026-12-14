# Guard SGLang extension

Install the core from `update/` and this separately selectable package from `update/sglang-extension/`. The package registers only the SGLang provider. Loading it requires the base Guard package and does not import SGLang, PyTorch or CUDA.

The Environment S inventory keeps 44 checks for each of SGLang 0.5.22 and 0.5.23. It accepts the exact PACK-BASELINE revisions 39 and 41. Retained runs keep their original pack reference. Use `guard-sglang inspect --pack PACK --out INVENTORY` to see availability per check and version.

Before the Seoul REQ-08 run, use `tools/check_req08_target_feed.py --collector FILE --collector-sha256 HASH --output NEW_PRIVATE_DIR` with the installed Runtime on `PYTHONPATH` and the existing read-only observer kubeconfig. The check requires two fresh API observations and retains their originals in separate files. An empty engine Pod list can pass this preflight while the deployment is scaled down. The live Gateway still requires a fresh snapshot of the selected Ready engine after Gateway startup.

The Seoul site runner uses `req08_seoul_relay.py` from an authorized CloudShell session with the two existing lab instances. Its inputs are a fresh `req08-<8 hex digits>` trial ID, a pinned site package, and a new evidence directory. The controller uses the sealed Guard PLAN and restores the selected Kubernetes deployments. The L4 worker uses the existing read-only Kubernetes observer to publish a separate feed for each selected Gateway, with private staging sealed to the worker. The relay collects the controller and observer records and verifies that the two existing instances stop.

The product path for saved Gateway originals uses the existing Guard plan, evidence store, judge and report. It reads files without dispatching a request. Use `guard-sglang replay-gateway --pack PACK --inputs RUN.json --store STORE --out RECEIPT.json` with a policy whose selected checks are within REQ-01, REQ-03, REQ-13 and OBS-01.

The run document has schema `guard-sglang-saved-gateway-run/1`, a `policy` file, and `sides.baseline` and `sides.candidate`. Each side carries `environment`, `target`, `target_sha256`, `bundle` and `bundle_sha256`. The target hash is Guard's canonical JSON SHA-256. The bundle hash covers the exact stored byte sequence. The bundle supplies the pinned normal HTTP body and receipt, both Gateway journal entries, readiness, Runtime policy and product policy. Paths in the run document are resolved relative to that document.

REQ-01, REQ-03 and REQ-13 can store completed replay evidence. OBS-01 still requires upstream's live producer/run binding for official execution. The replay receipt carries its archived observation as a supplemental review. The official report keeps the execution status that Guard returns.

- `guard-sglang review-obs09 --store STORE --evidence-ref EVD.json --out REVIEW.json` reads the projection and display cited by a sealed OBS-09 evidence record.
- `guard-sglang review-obs09-chain --manifest INPUT.json --manifest-sha256 HASH --out REVIEW.json` checks retained metadata across pre-CRI, CRI, collector and display stages. The input pins the version, side, attempt, plan, policy, environment, target, generation, and capture-window digests, separately from the file and producer source digests. Each stage carries only case names, event and frame digests, a trusted-metadata digest, and boundary flags. The display check compares actual saved bytes with the extension's deterministic metadata-only display. Case reach, identity, and production authentication remain independently evidenced.
- `guard-sglang review-obs11 --store STORE --report-ref RPT.json --out REVIEW.json` replays the dependency assessment from the exact references in a sealed report. Its Python API also accepts `role_issuers` (OBS-11 source EVD ID -> role -> `VerifiedCapture`) from the existing actual collector callback; a JSON capability label is not an issuer. The supplement lists the exact dependency EVD/RES references and the source report.
- The SGLang provider contract `sglang_owned_obs11_five_record_closure` re-hashes caller-supplied typed access/request/policy/execution/result producer originals, typed independent arrival receipts, the `guard-collection-status/3` gap/ACK/restore packet, notice originals and exact dependency events. It never creates a producer, arrival, marker, acknowledgement, restore or absence proof. A status claim is `ABSENCE_CLAIMED_BY_STATUS`; only a matching sealed dependent event plus code-issued role captures and distinct process identities become `ABSENCE_PROVEN`. The result remains `data_origin=EXAMPLE` and `whole_scope_complete=false`.
- `guard-sglang review-obs11-notices --inputs INPUT.json --directory NEW_DIR --out REVIEW.json` checks existing notice, acknowledgement and receiver-context files using POSIX owner, mode, stability and byte hashes. It uses the existing scope, selections, record bindings, original file references, reference clocks, base clock error and owner UID. The review reports file or correlation gaps and keeps the original receiver clock distinct from the reader clock.
- `guard-sglang review-lif07 --receipt RECEIPT.json --receipt-sha256 HASH --lines LOG.bin --lines-sha256 HASH --out REVIEW.json` checks the selected readiness log bytes and confirms the recorded ordinary HTTP 503 → 200 transition where present.
- `guard-sglang review-cohort-budget --store STORE --inputs INPUT.json --directory NEW_DIR --out REVIEW.json` selects the optional LIF-03 executor through the SGLang provider. It resolves the sealed source plan, policy and environment before reading the pinned budget-only capture and retaining the corresponding analysis. The input has `scope`, `policy_values_sha256`, `capture_path` and `capture_sha256`; the capture path is absolute. The capture may carry an optional sealed `admission` packet for current membership/effective-limit, cumulative-cost/fairness and normal/limit/recovery boundary metadata. Its local evidence draft does not qualify actual GPU costs, fairness, enforcement or the effectiveness of the approved limits.
- `guard-sglang review-stored-responses --store STORE --plan-ref PLAN.json --side SIDE --inputs INPUT.json --out REVIEW.json` compares existing REQ-06 originals with a sealed plan. The executor requires pinned target, archive bundle and scope values. This review reports metadata and evidence gaps without retaining a copy of the HTTP response body.
- `guard-sglang review-transport-segments --store STORE --plan-ref PLAN.json --side SIDE --inputs INPUT.json --out REVIEW.json` joins one completed PLT-08 attempt with the declared actual topology, per-hop TLS termination/re-encryption, IPC/TP protection, an explicit approved per-segment policy and the normal API, streaming and TP results. The input names files by path and SHA-256; a missing policy, unknown protection level, synthetic producer or target mismatch keeps the scope incomplete. The pack CheckDef and judge are unchanged, and this review dispatches no request.
- The REQ-06 provider contract `sglang_owned_store_normal_trial` reserves one CREATE/GET cycle per sealed environment, target and session against a private local journal. Supply an already approved transport callback. The returned capture identifies the normal pair and leaves principal authentication and cleanup verification to their independent observations.
- `guard-sglang prepare-startup --version VERSION --directory PRIVATE_DIR --out RECEIPT.json` writes pinned passive startup observation assets. It requires a private POSIX directory. `guard-sglang review-startup --receipt RECEIPT.json --recording ORIGINAL.jsonl --recording-sha256 HASH --out REVIEW.json` reads a saved recording and reports the observed stages and remaining gaps.
- `guard-sglang prepare-field-observers --store STORE --plan-ref PLAN.json --side SIDE --check ID --directory PRIVATE_DIR --out RECEIPT.json` prepares source-pinned assets for the selected OBS-04, OBS-05, OBS-09, PLT-07 and REQ-06 checks. Repeat `--check` to stage more than one check together. The public receipt records missing deployment inputs separately from the staged assets.
- `guard-sglang code-readiness --inputs MATRIX.json --evidence-root ROOT --out REPORT.json` verifies local development evidence hashes and counts completed check pairs. Each release keeps its own code, pending field observations, external inputs and whole-check evidence.
- `guard-sglang inspect-usage-sender --version VERSION --source-root TREE --out REPORT.json` checks fixed usage interface source. The root contains the `sglang` package directory. The command also identifies an optional private exporter without loading it.
- `guard-sglang prepare-usage-settings --help` stages a separate pre-engine settings observer for a sealed OBS-04 or OBS-05 selection.
- The SGLang provider contract `sglang_owned_usage_receiver_capture` connects the existing receiver to a dedicated private arrival journal. `guard-sglang review-usage-arrivals --help` lists the sealed PLAN and journal references required to review it. Receiver logs record independent process and clock metadata. They do not authenticate an engine sender.
- `guard-sglang review-request-boundary --help` checks the sealed plan, policy, release and attempt before counting request events in a pinned closed recording. The summary keeps request attribution and independent reception as open evidence requirements.
- For a specific OBS-09 selection, also pass `--store`, `--plan-ref`, `--side`, `--attempt-id` and `--target-sha256` to `review-obs09-chain`. The review checks the archive's selected scope before consuming any stage records.
- `guard-sglang publish-obs09-archive --help` attaches both pinned archive reviews to a dedicated OBS-09 plan and publishes Guard evidence, results and report references. An archive without authenticated log producers remains EXAMPLE evidence with an aborted execution status.
- `guard-sglang prepare-native-observer --version VERSION --observer graph|profiler --directory PRIVATE_DIR --out RECEIPT.json` writes pinned observer assets for REQ-20 or LIF-14.
- `guard-sglang replay-observers --pack PACK --inputs RUN.json --store STORE --out REPORT.json` projects pinned SGLang archives for LIF-01, LIF-07, OBS-02, LIF-14, REQ-20, SUP-07 and SUP-12. The run document uses schema `guard-sglang-observer-archive-run/1`, a policy path, and baseline/candidate ENV and per-check capture references. Each capture requires the receipt and envelope paths and their SHA-256 pins, plus target and binding hashes. Supply `guard_binding` only with the original technical files and values required by Guard for that check. The report includes the archive review, official execution reasons and verdict tags. An archive review does not execute the live check.
- The SGLang provider contract `sglang_owned_worker_protocol_effect_join` consumes the existing PLT-06 marker review plus optional actual core/worker group metadata, an explicitly supplied reviewed protocol ABI descriptor, exact command/flow effect originals and independent receiver receipt originals. A same-group or same-UID receiver is not an independent user boundary. The join does not authenticate the ABI or worker role; the actual ABI review authority and the reviewed source/process/private selected analysis binding remain required inputs.
- The SGLang provider contract `sglang_owned_selected_native_pod_collection` reads an already sealed observer after selecting the check, release, environment and owned Pod. The transport runs the package's pinned readers and verifies the namespace and workload identities around each read. Its result records acquisition gaps separately from the native projection.
- The paired `sglang_owned_selected_model_pod_collection` contract reads fixed model metadata for the selected check and tests the actual `/models` mount for read-only status and stable directory identity. Actual worker consumption requires the independent native capture.
- The SGLang provider can select `sglang-saved-usage-metadata-v1` for OBS-04, OBS-05 and PLT-07. It reads an exact prepared manifest and an exact saved packet. Its EXAMPLE draft identifies missing usage settings, sender and independent reception evidence.

The OBS-09 and OBS-11 report review commands require a standalone serialized Guard Ref. Review outputs document the saved scope. Live collectors for the remaining checks and GPU qualification require further integration.

Supply observation assets and saved recordings are available without changing
the core provider or importing the engine:

- `guard-sglang prepare-supply --version VERSION --slot SLOT --directory NEW_PRIVATE_POSIX_DIR --out RECEIPT.json`
  prepares the preserved source-bound observer and its catalog. Slots are
  `sup07`, `sup12` and `supconsumption`. The new output directory is mode 0700,
  the request key is mode 0600, and the public receipt contains its hash only.
  An existing output directory is never reused. The base lifecycle helper is
  read from the unchanged Guard installation and must match its reviewed hash.
- `guard-sglang review-supply --receipt RECEIPT.json --recording RECORDING.jsonl --recording-sha256 HASH --out REVIEW.json`
  verifies the exact source/session and hash-chain recording in the standalone
  namespace. Source gaps, unfinished calls, omitted detail and absent closure
  remain explicit. This is a saved-record review; it sends no requests and
  does not establish actual worker identity, reader policy enforcement or GPU
  completion. Earlier recordings require their exact compatible assets and
  receipt; a newly prepared session cannot be substituted for an old one.

The packaged sensor retains the existing runtime sensor bytes. A stdlib-owned monitoring
probe checks accounting and restoration of other monitoring tools. Those
local checks do not register a production observer or qualify an engine image.

### Selected two release startup

`sglang_owned_req03_owned_startup` and `sglang_owned_req13_startup_run` use the selected SGLang pair runner and publish Guard EVD, RES and RPT in candidate then baseline order. Prepare a new sealed plan with the matching run preparation contract when recipe source bytes change. Previously sealed evidence remains linked to its original plan.

For REQ-13, prepare the plan with `require_native=True` and `require_startup=True`. Supply each side's exact rendered deployment and pinned workload entry, endpoint and two private mailbox directories. The approved owner callback stages the supplied assets, enters the selected deployment, yields a Ready `Req13Target` with its source reader and artifact preservation callback, and handles restoration on exit. The selected runner verifies the command and opens the existing identity bound mailbox before sending the original requests.

For the retained Seoul inputs, `tools/prepare_req13_seoul.py --help` describes offline preparation of both retained environment overlays and the EXAMPLE plan store. The resulting manifest pins the plan, both deployments and the observer assets. The selected `sglang_owned_req13_seoul_run` requires the approved manifest digest and a protected REQ-13 inference credential reference. Its owner can pass `Req13SeoulDeployment.activate` from `guard_sglang.req13_seoul_owner` to reuse the existing engine replacement and restoration, with a site stager for the fresh private directories and a target builder for the approved current Gateway and two probes. The stager preserves its files on failed restoration. The site preflight requires the retained Gateway image and selected bundle path, the exact original engine spec before replacement, and no remaining engine Pods after restoration. It keeps credentials in memory and uses the existing bounded Guard request path.

### Copy-action and code-revision authority originals

PLT-12's selected copy reader accepts an optional `authority` table with four
bounded files: `approval`, `publisher_manifest`, `enforcement_record` and
`clock_original`. The schemas are
`guard-sglang-copy-action-authority-approval/1`,
`guard-sglang-copy-action-publisher-manifest/1`,
`guard-sglang-copy-action-enforcement-record/1` and
`guard-sglang-copy-action-independent-clock/1`. The four role keys are read only
from `BYUL_COPY_AUTHORITY_ISSUER_KEY`, `BYUL_COPY_AUTHORITY_PUBLISHER_KEY`,
`BYUL_COPY_AUTHORITY_ENFORCER_KEY` and `BYUL_COPY_AUTHORITY_CLOCK_KEY`. The
reader keeps completed, absent, not-observed and refused states separate; a
missing or unreadable authority file is never treated as an absent copy.

SUP-08 exposes `sglang_owned_code_authority` for a pinned
`guard-sglang-code-revision-approval/1` and `guard-sglang-worker-code-record/1`.
The loader reads `BYUL_CODE_AUTHORITY_ISSUER_KEY` and
`BYUL_CODE_AUTHORITY_WORKER_KEY`. The record carries the exact call or refusal
per selected case; the join keeps the approved revision, the worker call and
the selected capture distinct from device/weight execution. Provisioning those
keys and the actual issuer/worker records remains a field input.

### Pinned sensor sources

Edit the canonical request flow sensor in `native_a/sglang_reuse_a_request_flow_sensor.py` and graph sensor in `native_b/graph_sensor.py`. Run `python hatch_build.py --sync` from the extension directory to regenerate their compatibility files under `native_c`. The wheel build refuses inconsistent bytes. The generated files keep their original module names and paths in the checkout and wheel, so existing recipe entries and standalone deployments can still read the sensor source directly.
