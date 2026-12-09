"""guard CLI (SPEC §10)."""

from __future__ import annotations

import json
from collections.abc import Callable
import tomllib
from datetime import datetime, timezone
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Optional

import typer
import yaml

from guard.collectors.file import load_bounded_json, load_environment, load_policy
from guard.collectors.change import read_change, resolve_plan, save_change, extracted_input
from guard.collectors.updates import update_object
from guard.core.change_selection import build_context
from guard.collectors.manual import ManualEvidenceError, build_template, dump_template, import_evidence, read_document
from guard.collectors.policy_template import write_policy_template
from guard.configuration import validate_requested_config
from guard.core.execution_recipe import execution_lock, validate_policy_time
from guard.core.judge import default_verdict_mode, judge_plan, verdict_mode_of
from guard.core.report import build_report
from guard.core.run import recover_pending_locked, run_plan
from guard.core.select import select as select_plan
from guard.models import Mode, Pack, Plan, load_pack, utcnow
from guard.models.objects import Report
from guard.models.hashing import sha256_hex
from guard.store import Store
from guard.store import IntegrityError
from guard.store.packs import PackNotStoredError, get_pack, put_pack
from guard.application import execute_saved_update, execute_update, execute_validation, run_config, update_readiness, validation_readiness
from guard.store.bundle import export_bundle, restore_bundle, verify_complete, DEFAULT_MAX_BYTES
from guard.core.preflight import validate_pack
from guard.models import new_id
from guard.preparation_guidance import annotate, input_failure, read_inputs

app = typer.Typer(add_completion=False, no_args_is_help=True, help="서빙엔진 보안 검증")
pack_app = typer.Typer(add_completion=False, no_args_is_help=True, help="팩 보존본")
app.add_typer(pack_app, name="pack")
evidence_app = typer.Typer(add_completion=False, no_args_is_help=True, help="수동 증거 입력·저장소 반출·복원")
app.add_typer(evidence_app, name="evidence")
policy_app = typer.Typer(add_completion=False, no_args_is_help=True, help="기업 정책 입력 양식")
app.add_typer(policy_app, name="policy")
env_app = typer.Typer(add_completion=False, no_args_is_help=True, help="환경 입력 갱신")
app.add_typer(env_app, name="env")

ConfigOpt = typer.Option(Path("guard.toml"), "--config", help="플러그인 설정 파일")
StoreOpt = typer.Option(None, "--store", help="저장소 경로 (기본: guard.toml의 store 또는 .guard)")


def _config(path: Path) -> dict:
    if not path.exists() and path == Path("guard.toml"):
        return {}
    config = tomllib.loads(path.read_text(encoding="utf-8"))
    validate_requested_config(config)
    return config


def _store(store: Optional[Path], cfg: dict) -> Store:
    return Store(store or Path(cfg.get("store", ".guard")))


def _change_inputs(value, previous_plan, pack, cfg, store):
    """검증 실패 시 새 저장소·실행 출력 없이 반환한다."""
    root = store or Path(cfg.get("store", ".guard"))
    needs_store = previous_plan is not None or (value is not None and not Path(value).is_file())
    source = Store.read_only(root) if needs_store else None
    return read_change(value, pack, source), resolve_plan(source, previous_plan), source


def _plan_and_pack(st: Store, plan_id: str, pack_dir: Optional[Path], allow_snapshot: bool = False) -> tuple[Plan, Pack]:
    """PLAN과 그 PLAN이 쓴 팩. 디스크의 팩이 PLAN의 팩 Ref와 다르면 run은 중단하고, judge·report는
    (allow_snapshot) 저장소의 팩 보존본을 읽는다. 보존본도 없으면 중단한다(팩 해시 검증은 양쪽 모두)."""
    pid, _, rev = plan_id.partition("@")
    plan = st.get(pid, int(rev)) if rev else st.latest(pid)
    if plan.kind != "PLAN":
        raise typer.BadParameter(f"{plan_id} is not a PLAN")
    try:
        pack = load_pack(pack_dir or Path("packs") / plan.inputs.pack.id)
    except (OSError, ValueError, yaml.YAMLError):
        if allow_snapshot:
            return plan, get_pack(st, plan.inputs.pack)
        raise
    if pack.ref() == plan.inputs.pack:
        return plan, pack
    msg = f"pack on disk differs from the one the plan used ({plan.inputs.pack.id} rev {plan.inputs.pack.revision})"
    if not allow_snapshot:
        raise typer.BadParameter(msg)
    try:
        return plan, get_pack(st, plan.inputs.pack)
    except PackNotStoredError as exc:
        raise typer.BadParameter(f"{msg}; no stored pack snapshot either ({exc})") from exc


def _as_of(value: Optional[str]) -> datetime:
    if not value:
        return utcnow()
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.utcoffset() is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _publish_report(path: Path, report) -> None:
    temporary = None
    try:
        with NamedTemporaryFile(dir=path.parent, suffix=".tmp", delete=False, mode="w", encoding="utf-8") as stream:
            temporary = Path(stream.name)
            json.dump(report.to_dict(), stream, ensure_ascii=False, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _replay_inputs(store, plan, source, attempt, as_of):
    if source is None:
        return attempt, _as_of(as_of) if as_of else None, None, None
    report = Report.model_validate_json(source.read_bytes())
    report = store.resolve(report.ref())
    store.validate_object(report)
    plans = [store.resolve(ref) for ref in report.inputs_manifest if ref.kind == "PLAN"]
    predecessors = [item.inputs.previous_plan for item in plans]
    primary_plans = [item.ref() for item in plans if item.ref() not in predecessors]
    if primary_plans != [plan.ref()] or (attempt is not None and attempt != report.execution_attempt_id):
        raise typer.BadParameter("선택한 PLAN 또는 시도가 원본 보고서와 다릅니다")
    requested_time = _as_of(as_of) if as_of else report.as_of
    if requested_time is None or (report.as_of is not None and requested_time != report.as_of):
        raise typer.BadParameter("원본 보고서의 판정 시각을 확인할 수 없습니다")
    evds = [store.resolve(ref) for ref in report.inputs_manifest if ref.kind == "EVD"]
    return report.execution_attempt_id, requested_time, [evd for evd in evds if evd.plan == plan.ref()], report


@policy_app.command("template")
def policy_template(
    pack: Path = typer.Option(..., "--pack", help="정책 파라미터를 읽을 팩 경로"),
    out: Path = typer.Option(..., "--out", help="새 정책 YAML 경로 (기존 파일 덮어쓰기 금지)"),
) -> None:
    """팩에 선언된 정책 키의 설명과 빈 values를 생성한다. 시험·저장소 생성 없음."""
    try:
        write_policy_template(load_pack(pack), out)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        typer.echo(f"정책 양식 생성 실패: {exc}", err=True)
        raise typer.Exit(1) from exc
    typer.echo(f"DRAFT 정책 양식 생성: {out}")


def _update_input(kind, base, patch, config, store, out):
    if out is not None and (out.exists() or not out.parent.is_dir()):
        raise typer.BadParameter("--out must be a new file in an existing directory")
    cfg = _config(config)
    obj = update_object(_store(store, cfg), base, patch, kind=kind)
    if out is not None:
        with out.open("x", encoding="utf-8") as stream:
            yaml.safe_dump(obj.to_dict(), stream, allow_unicode=True, sort_keys=False)
    typer.echo(f"{obj.id}@{obj.revision} sha256={obj.content_sha256}")


@env_app.command("update")
def env_update(base: str = typer.Option(..., "--base"), patch: Path = typer.Option(..., "--patch"),
               out: Optional[Path] = typer.Option(None, "--out"), config: Path = ConfigOpt,
               store: Optional[Path] = StoreOpt):
    """최신 ENV에 부분 갱신을 적용해 같은 ID의 새 revision을 저장한다."""
    _update_input("ENV", base, patch, config, store, out)


@policy_app.command("update")
def policy_update(base: str = typer.Option(..., "--base"), patch: Path = typer.Option(..., "--patch"),
                  out: Optional[Path] = typer.Option(None, "--out"), config: Path = ConfigOpt,
                  store: Optional[Path] = StoreOpt):
    """최신 POL에 부분 갱신을 적용해 같은 ID의 새 revision을 저장한다."""
    _update_input("POL", base, patch, config, store, out)


@app.command("diff")
def engine_diff(engine: Optional[str] = typer.Option(None, "--engine"), baseline: str = typer.Option(..., "--from"), candidate: str = typer.Option(..., "--to"),
                repository: Optional[Path] = typer.Option(None, "--repository", help="기존 git 저장소; 지정 시 fetch하지 않음"),
                pack: Path = typer.Option(Path("packs/PACK-BASELINE"), "--pack"),
                config: Path = ConfigOpt, store: Optional[Path] = StoreOpt):
    """엔진 소스의 원본 바이트와 경로 규칙에서 CHG를 만든다. 엔진을 실행하지 않는다."""
    from guard.adapters.git_diff import extract_git_change, prepare_source_repository
    cfg = _config(config)
    pk = load_pack(pack)
    options = cfg.get("engine_source", {})
    engine = engine or options.get("engine") or (cfg.get("adapter", {}).get("name") if cfg.get("adapter", {}).get("name") != "fake" else None) or "vllm"
    if repository is None:
        repository = prepare_source_repository(options, engine=engine)
    extracted = extract_git_change(repository, baseline, candidate, pack=pk, engine=engine)
    saved = save_change(_store(store, cfg), extracted_input(extracted, pk))
    typer.echo(f"{saved.id}@{saved.revision} sha256={saved.content_sha256}")
    typer.echo(json.dumps(saved.analysis or {}, ensure_ascii=False, sort_keys=True))


@app.command("model-diff")
def model_diff(baseline: Path = typer.Option(..., "--from"), candidate: Path = typer.Option(..., "--to"),
               baseline_id: Optional[str] = typer.Option(None, "--baseline-id"),
               candidate_id: Optional[str] = typer.Option(None, "--candidate-id"),
               pack: Path = typer.Option(Path("packs/PACK-BASELINE"), "--pack"),
               config: Path = ConfigOpt, store: Optional[Path] = StoreOpt):
    """로컬 snapshot/manifest의 변경을 CHG로 보존한다. 모델 코드를 실행하지 않는다."""
    from guard.collectors.model_manifest import extract_model_change
    cfg, pk = _config(config), load_pack(pack)
    extracted = extract_model_change(baseline, candidate, baseline_id=baseline_id, candidate_id=candidate_id, pack=pk)
    saved = save_change(_store(store, cfg), extracted_input(extracted, pk))
    typer.echo(f"{saved.id}@{saved.revision} sha256={saved.content_sha256}")
    typer.echo(json.dumps(saved.analysis or {}, ensure_ascii=False, sort_keys=True))


@app.command()
def select(
    pack: Path = typer.Option(..., "--pack"),
    env: Path = typer.Option(..., "--env"),
    policy: Path = typer.Option(..., "--policy"),
    change: Optional[str] = typer.Option(None, "--change", help="CHG YAML/JSON 또는 저장 CHG Ref"),
    previous_plan: Optional[str] = typer.Option(None, "--previous-plan"),
    config: Path = ConfigOpt,
    store: Optional[Path] = StoreOpt,
) -> None:
    """ENV + POL + 팩 → PLAN"""
    cfg = _config(config)
    p = load_pack(pack)
    validate_pack(p)
    e, pol = load_environment(env), load_policy(policy, p)
    validate_policy_time(pol)
    change_input, previous, source = _change_inputs(change, previous_plan, p, cfg, store)
    preview = None
    if change_input is not None or previous is not None:
        preview = build_context(source, previous, p, [e], pol, cfg, change_input.change if change_input else None, read_only=True)
    st = _store(store, cfg)
    put_pack(st, pack)  # select 시점 팩 보존본
    st.put(e)
    st.put(pol)
    chg = save_change(st, change_input) if change_input is not None else None
    context = build_context(st, previous, p, [e], pol, cfg, chg) if chg is not None or previous is not None else None
    if preview and context and preview.execution_recipe_sha256 != context.execution_recipe_sha256:
        raise ValueError("EXECUTION_RECIPE_CHANGED_RESELECT_REQUIRED")
    plan = select_plan(p, [e], pol, change=chg, context=context) if context is not None else select_plan(p, [e], pol)
    from guard.core.execution_recipe import bind_recipe
    plan = bind_recipe(plan, cfg, [e], from_selection_context=context is not None)
    st.put(plan)
    selected = [i for i in plan.items if i.selected]
    auto = [i for i in selected if not i.gaps]
    typer.echo(f"{plan.id}@{plan.revision}  selected {len(selected)}/{len(plan.items)}, automatable {len(auto)}")
    typer.echo(plan.id)


@app.command()
def run(
    plan: str = typer.Option(..., "--plan", help="PLAN id (또는 id@revision)"),
    pack: Optional[Path] = typer.Option(None, "--pack"),
    fake_scenario: Optional[str] = typer.Option(None, "--fake-scenario", help="FakeExecutor 시나리오 덮어쓰기"),
    replace_manual: bool = typer.Option(False, "--replace-manual", help="수동 증거를 새 실행 revision으로 명시적으로 대체"),
    config: Path = ConfigOpt,
    store: Optional[Path] = StoreOpt,
) -> None:
    """PLAN → EVD (판정하지 않는다)"""
    cfg = _config(config)
    if fake_scenario:
        cfg.setdefault("fake", {})["scenario"] = fake_scenario
    st = _store(store, cfg)
    pl, pk = _plan_and_pack(st, plan, pack)
    try:
        get_pack(st, pl.inputs.pack)
    except PackNotStoredError:
        if pk.path is None:
            raise
        put_pack(st, pk.path, expected_ref=pl.inputs.pack)
    failed = False
    if pl.mode == Mode.update:
        evds, failed = execute_saved_update(st, pk, pl, cfg, st.root / "runs" / new_id("UPDATE"),
                                            replace_manual=replace_manual)
    else:
        rc = run_config(cfg)
        rc.replace_manual = replace_manual
        evds = run_plan(st, pk, pl, rc)
    counts: dict[str, int] = {}
    for e in evds:
        counts[e.execution.status.value] = counts.get(e.execution.status.value, 0) + 1
    typer.echo(f"{len(evds)} evidence: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    for e in evds:
        if e.execution.status.value == "COMPLETED" or e.execution.status.value == "ABORTED":
            typer.echo(f"  {e.check_id} {e.id}@{e.revision} {e.execution.status.value} origin={e.data_origin.value}")
    if any(e.execution.cleanup_errors for e in evds):
        typer.echo("probe cleanup incomplete; inspect execution.cleanup_errors and labelled resources")
        raise typer.Exit(1)
    if failed:
        raise typer.Exit(1)


@app.command()
def judge(
    plan: str = typer.Option(..., "--plan"),
    pack: Optional[Path] = typer.Option(None, "--pack"),
    as_of: Optional[str] = typer.Option(None, "--as-of", help="예외 만료 판단 시각 (RFC3339, 기본 현재)"),
    attempt: Optional[str] = typer.Option(None, "--attempt", help="판정할 정확한 실행 시도 ID"),
    from_report: Optional[Path] = typer.Option(None, "--from-report", help="저장된 원본 RPT의 증거와 시각으로 재판정"),
    config: Path = ConfigOpt,
    store: Optional[Path] = StoreOpt,
) -> None:
    """EVD → RES (재실행 = 재판정)"""
    cfg = _config(config)
    st = _store(store, cfg)
    pl, pk = _plan_and_pack(st, plan, pack, allow_snapshot=True)
    attempt, judgment_time, evds, original = _replay_inputs(st, pl, from_report, attempt, as_of)
    # A stored original report is replayed with its own verdict version; new judgments use the
    # current default (binary-v3 since DECISIONS 2026-12-09).
    mode = default_verdict_mode() if original is None else verdict_mode_of(original)
    results = judge_plan(st, pk, pl, judgment_time or utcnow(), attempt_id=attempt, evidence=evds,
                         verdict_mode=mode)
    counts: dict[str, int] = {}
    for r in results:
        counts[r.verdicts.security.value] = counts.get(r.verdicts.security.value, 0) + 1
    with_reasons = sum(r.verdicts.security.value == "PASS" and bool(r.security_reason_tags) for r in results)
    typer.echo(f"{len(results)} results (security): " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))
               + (f" (PASS(사유 있음) {with_reasons})" if with_reasons else ""))
    for r in results:
        if r.judge.name != "none" or r.security_failure_tags or r.security_reason_tags:
            tags = f" security_failure_tags={','.join(r.security_failure_tags)}" if r.security_failure_tags else ""
            if r.security_reason_tags:
                tags += f" security_reason_tags={','.join(r.security_reason_tags)}"
            if r.security_impact is not None:
                tags += f" impact={r.security_impact}"
            functional = (f" functional={r.verdicts.functional.value}" if r.verdicts.functional is not None else "")
            typer.echo(f"  {r.check_id} {r.id}@{r.revision} security={r.verdicts.security.value}"
                       f"{functional} level={r.verification_level}{tags}")


@app.command()
def report(
    plan: str = typer.Option(..., "--plan"),
    pack: Optional[Path] = typer.Option(None, "--pack"),
    json_out: Path = typer.Option(Path("report.json"), "--json"),
    as_of: Optional[str] = typer.Option(None, "--as-of"),
    attempt: Optional[str] = typer.Option(None, "--attempt", help="보고할 정확한 실행 시도 ID"),
    from_report: Optional[Path] = typer.Option(None, "--from-report", help="저장된 원본 RPT의 증거와 시각으로 보고"),
    config: Path = ConfigOpt,
    store: Optional[Path] = StoreOpt,
) -> None:
    """RES → RPT(JSON). 화면은 byul platform이 RPT JSON을 읽어 보여준다."""
    cfg = _config(config)
    st = _store(store, cfg)
    pl, pk = _plan_and_pack(st, plan, pack, allow_snapshot=True)
    with execution_lock(st.root, pl.id):
        attempt, judgment_time, evds, original = _replay_inputs(st, pl, from_report, attempt, as_of)
        judged = None if original is None else [
            st.resolve(side.result)
            for row in original.by_check if row.selected
            for side in (row.single, row.baseline, row.candidate)
            if side is not None and side.result is not None
        ]
        mode = default_verdict_mode() if original is None else verdict_mode_of(original)
        try:
            rpt = build_report(st, pk, pl, judgment_time, attempt_id=attempt, evidence=evds, judged=judged,
                               verdict_mode=mode, original_report=original)
        except ValueError as exc:
            if not str(exc).startswith("RESULT_VERDICT_VERSION_PENDING"):
                raise
            # A result of an older verdict version exists for this evidence: re-judge first (DECISIONS 2026-12-09).
            typer.echo(f"report refused: {exc}; run `guard judge --plan {plan}` first")
            raise typer.Exit(1)
        st.put(rpt)
    _publish_report(json_out, rpt)
    typer.echo(f"{rpt.id}@{rpt.revision} official={rpt.official} → {json_out}")


@evidence_app.command("template")
def evidence_template(
    plan: str = typer.Option(..., "--plan"),
    out: Path = typer.Option(Path("manual-evidence.yaml"), "--out"),
    include_automated: bool = typer.Option(False, "--include-automated", help="자동 실행기가 있는 점검도(override_reason 필요)"),
    pack: Optional[Path] = typer.Option(None, "--pack"),
    config: Path = ConfigOpt,
    store: Optional[Path] = StoreOpt,
) -> None:
    """수동 입력이 필요한 점검의 빈 YAML 양식을 만든다."""
    st = _store(store, _config(config))
    pl, pk = _plan_and_pack(st, plan, pack, allow_snapshot=True)
    doc = build_template(st, pk, pl, include_automated=include_automated)
    out.write_text(dump_template(doc), encoding="utf-8")
    typer.echo(f"{len(doc['checks'])} entries → {out}")


@evidence_app.command("import")
def evidence_import(
    file: Path = typer.Argument(..., help="채운 양식 YAML (첨부 경로는 이 파일 기준)"),
    pack: Optional[Path] = typer.Option(None, "--pack"),
    config: Path = ConfigOpt,
    store: Optional[Path] = StoreOpt,
) -> None:
    """양식·첨부·초안 검증 후 DECLARED 증거 객체를 한 배치로 저장한다."""
    st = _store(store, _config(config))
    try:
        head = read_document(file)
        p = head["plan"]
        pl, pk = _plan_and_pack(st, f"{p['id']}@{p['revision']}", pack, allow_snapshot=True)
        result = import_evidence(st, pk, file, document=head)
    except (ManualEvidenceError, ValueError, KeyError, OSError, IntegrityError) as exc:
        detail = str(exc) if isinstance(exc, ManualEvidenceError) else type(exc).__name__
        typer.echo(f"evidence import failed (no evidence objects imported): {detail}")
        raise typer.Exit(1)
    typer.echo(f"imported {len(result['imported'])}: {', '.join(result['imported']) or '-'}; "
               f"skipped (not filled) {len(result['skipped'])}")


@app.command()
def update(
    pack: Path = typer.Option(..., "--pack"),
    baseline: Path = typer.Option(..., "--baseline"),
    candidate: Path = typer.Option(..., "--candidate"),
    policy: Path = typer.Option(..., "--policy"),
    change: Optional[str] = typer.Option(None, "--change"),
    previous_plan: Optional[str] = typer.Option(None, "--previous-plan"),
    output: Path = typer.Option(Path("out/updates"), "--output"),
    as_of: Optional[str] = typer.Option(None, "--as-of", help="예외 만료 판단 시각 (RFC3339, 기본 현재)"),
    config: Path = ConfigOpt,
    store: Optional[Path] = StoreOpt,
) -> None:
    """Two environments → side-specific execution → JSON comparison."""
    cfg = _config(config)
    pk = load_pack(pack)
    validate_pack(pk)
    envs = [load_environment(baseline), load_environment(candidate)]
    pol = load_policy(policy, pk)
    change_input, previous, source = _change_inputs(change, previous_plan, pk, cfg, store)
    if change_input is not None or previous is not None:
        build_context(source, previous, pk, envs, pol, cfg, change_input.change if change_input else None,
                      mode="update", read_only=True)
    folder = output / new_id("UPDATE")
    judged_at = _as_of(as_of)
    extra = {"change": change_input, "previous_plan": previous} if change_input is not None or previous is not None else {}
    rpt, failed = execute_update(_store(store, cfg), pk, envs, pol, cfg, folder, judged_at, **extra)
    _publish_report(folder / "report.json", rpt)
    typer.echo(f"{rpt.id} official={rpt.official} → {folder}")
    raise typer.Exit(1 if failed else 0)


@pack_app.command("import")
def pack_import(
    pack: Path = typer.Option(..., "--pack", help="팩 폴더(예: git archive로 꺼낸 과거 revision)"),
    config: Path = ConfigOpt,
    store: Optional[Path] = StoreOpt,
) -> None:
    """팩 폴더를 해시 검증한 뒤 저장소에 보존본으로 넣는다(과거 PLAN 재판정용)."""
    st = _store(store, _config(config))
    try:
        ref = put_pack(st, pack)
    except Exception as exc:  # noqa: BLE001 - 사용자에게 검증 실패를 보여준다
        typer.echo(f"pack import failed: {exc}")
        raise typer.Exit(1)
    typer.echo(f"stored {ref.id} rev {ref.revision} sha256 {ref.sha256[:16]}… in {st.root}")


@app.command("validate")
def validate(
    pack: Path = typer.Option(..., "--pack"),
    env: Path = typer.Option(..., "--env"),
    policy: Path = typer.Option(..., "--policy"),
    output: Path = typer.Option(Path("out/validations"), "--output"),
    config: Path = ConfigOpt,
    store: Optional[Path] = StoreOpt,
) -> None:
    """단일 managed 엔진 기동 → 실제 점검 → 보고서·정리. canary는 DRAFT 시험용 무해 표식이다."""
    cfg = _config(config)
    pk = load_pack(pack)
    environment = load_environment(env)
    pol = load_policy(policy, pk)
    folder = output / new_id("VALIDATE")
    rpt, failed = execute_validation(_store(store, cfg), pk, environment, pol, cfg, folder, utcnow())
    _publish_report(folder / "report.json", rpt)
    typer.echo(f"{rpt.id} official={rpt.official} → {folder}")
    raise typer.Exit(1 if failed else 0)


@app.command("prepare-validation")
def prepare_validation(
    pack: Path = typer.Option(..., "--pack"),
    env: Path = typer.Option(..., "--env"),
    policy: Path = typer.Option(..., "--policy"),
    config: Path = ConfigOpt,
) -> None:
    """단일 환경의 읽기 전용 준비 검사. 기동·pull·저장을 하지 않는다."""
    loaded, issues = read_inputs({"pack": pack, "single": env, "policy": policy, "config": config},
        pack_loader=load_pack, environment_loader=load_environment, policy_loader=load_policy, config_loader=_config)
    try:
        data = input_failure(issues) if issues else annotate(validation_readiness(
            loaded["pack"], loaded["single"], loaded["policy"], loaded["config"]))
    except Exception as exc:
        data = annotate({"ready": False, "checks": [{"check": "input-files", "ok": False,
                "detail": "preparation failed; verify file paths, schema and pack hashes"}]})
    typer.echo(json.dumps(data, ensure_ascii=False, indent=2))
    raise typer.Exit(0 if data["ready"] else 1)


@app.command("prepare-update")
def prepare_update(
    pack: Path = typer.Option(..., "--pack"),
    baseline: Path = typer.Option(..., "--baseline"),
    candidate: Path = typer.Option(..., "--candidate"),
    policy: Path = typer.Option(..., "--policy"),
    change: Optional[str] = typer.Option(None, "--change"),
    previous_plan: Optional[str] = typer.Option(None, "--previous-plan"),
    store: Optional[Path] = StoreOpt,
    config: Path = ConfigOpt,
) -> None:
    """입력·Docker·로컬 이미지·모델 사전 검사. 엔진/자원/저장소를 만들지 않는다."""
    loaded, issues = read_inputs({"pack": pack, "baseline": baseline, "candidate": candidate,
        "policy": policy, "config": config}, pack_loader=load_pack, environment_loader=load_environment,
        policy_loader=load_policy, config_loader=_config)
    try:
        extra = {}
        if not issues and (change is not None or previous_plan is not None):
            ci, previous, source = _change_inputs(change, previous_plan, loaded["pack"], loaded["config"], store)
            extra = {"change": ci, "previous_plan": previous, "source_store": source}
        data = input_failure(issues) if issues else annotate(update_readiness(loaded["pack"],
            [loaded["baseline"], loaded["candidate"]], loaded["policy"], loaded["config"], **extra))
    except Exception as exc:
        data = annotate({"ready": False, "checks": [{"check": "input-files", "ok": False,
                "detail": "preparation failed; verify file paths, schema and pack hashes"}]})
    typer.echo(json.dumps(data, ensure_ascii=False, indent=2))
    raise typer.Exit(0 if data["ready"] else 1)


@evidence_app.command("export")
def evidence_export(store: Path = typer.Option(..., "--store"), output: Path = typer.Option(..., "--output"),
                    from_report: Optional[Path] = typer.Option(None, "--from-report", help="이 RPT의 정확한 증거만 반출")) -> None:
    """원본을 변경하지 않고 DB·artifacts·팩 보존본만 검증해 zip으로 반출."""
    try:
        if from_report is None:
            manifest = export_bundle(store, output)
        else:
            report = Report.model_validate_json(from_report.read_bytes())
            manifest = export_bundle(store, output, report_ref=report.ref())
    except Exception as exc:
        typer.echo(f"export failed ({type(exc).__name__}): {exc}")
        raise typer.Exit(1)
    typer.echo(f"exported {len(manifest['files'])} verified files → {output}")


@evidence_app.command("restore")
def evidence_restore(bundle: Path = typer.Option(..., "--bundle"), destination: Path = typer.Option(..., "--destination"),
                     max_bytes: int = typer.Option(DEFAULT_MAX_BYTES, "--max-bytes", min=1)) -> None:
    """새 경로에만 복원. 경로·용량·해시·객체 참조·팩 보존본 검증 후 공개."""
    try:
        manifest = restore_bundle(bundle, destination, max_bytes=max_bytes)
    except Exception as exc:
        typer.echo(f"restore failed ({type(exc).__name__}): {exc}")
        raise typer.Exit(1)
    typer.echo(f"restored {len(manifest['files'])} verified files → {destination}")


@app.command()
def verify(config: Path = ConfigOpt, store: Optional[Path] = StoreOpt) -> None:
    """저장소 해시·참조·증거 파일 일괄 검증"""
    try:
        root = store or Path(_config(config).get("store", ".guard"))
        verify_complete(Store.read_only(root))
    except (IntegrityError, OSError, ValueError) as error:
        typer.echo(f"verify failed: {error}", err=True)
        raise typer.Exit(1) from None
    typer.echo("OK")


@evidence_app.command("recover")
def evidence_recover(
    plan: str = typer.Option(..., "--plan"),
    attempt: str = typer.Option(..., "--attempt"),
    store: Path = typer.Option(..., "--store"),
) -> None:
    """중단된 시도의 봉인 증거를 시험 재실행 없이 저장소에 복구한다."""
    Store.read_only(store)
    st = Store(store)
    pl = resolve_plan(st, plan)
    with execution_lock(st.root, pl.id):
        recovered = recover_pending_locked(st, pl, attempt)
    typer.echo(f"{attempt}: {len(recovered)} sealed evidence fragment(s) recovered")


@app.command("prepare-model-read-scope")
def prepare_model_read_scope(
    env: Path = typer.Option(..., "--env"),
    target: Path = typer.Option(..., "--target"),
    model_manifest: Path = typer.Option(..., "--model-manifest"),
    model_root: str = typer.Option(..., "--model-root"),
    output: Path = typer.Option(..., "--output"),
    nonsecret_model_weights: bool = typer.Option(False, "--nonsecret-model-weights"),
    hash_model_bytes: bool = typer.Option(False, "--hash-model-bytes"),
    max_hash_bytes: int = typer.Option(2**31, "--max-hash-bytes"),
    target_sha256: str | None = typer.Option(None, "--target-sha256", help="저장된 정상 HTTP 대상 파일의 바이트 해시"),
    model_manifest_sha256: str | None = typer.Option(None, "--model-manifest-sha256", help="승인 모델 참조 파일의 바이트 해시"),
) -> None:
    """선언한 비밀 아닌 safetensors 참조 범위를 만든다. 모델 파일을 읽지 않는다."""
    from guard.collectors.model_read_scope import build_scope
    from guard.collectors.route_observations import validate_output
    from guard.models import canonical_json
    try:
        scope_options = {"nonsecret_model_weights": nonsecret_model_weights,
                         "hash_model_bytes": hash_model_bytes, "max_hash_bytes": max_hash_bytes}
        if target_sha256 is None and model_manifest_sha256 is None:
            environment = load_environment(env)
            topology = load_bounded_json(target)
            value = build_scope(environment, topology, model_manifest, model_root, **scope_options)
        else:
            from guard.executors.lifecycle_transition_scope import prepare_scope
            value = prepare_scope(env, target, model_manifest, model_root, expected_target_sha256=target_sha256,
                                  approved_manifest_sha256=model_manifest_sha256, **scope_options)
        validate_output(output, Path(__file__).resolve().parents[3])
        with output.absolute().open("xb") as stream:
            stream.write(canonical_json(value))
    except (OSError, ValueError, TypeError):
        typer.echo("MODEL_READ_SCOPE_PREPARATION_FAILED")
        raise typer.Exit(2)
    typer.echo(json.dumps({"prepared":True,"model_files_read":False,"approval_verified":False}))


@app.command("prepare-engine-callbacks")
def prepare_engine_callbacks(output: Path = typer.Option(..., "--output", help="새 준비 자산 폴더"),
    lab_faults: bool = typer.Option(False, "--lab-faults", help="소유 실험 환경의 LIF-08 예외 주입을 켠다"),
    lab_kernel_checks: bool = typer.Option(False, "--lab-kernel-checks", help="소유 실험 환경의 REQ-19 kernel 범위·REQ-20 graph replay 대조(GPU 동기화)를 켠다"),
    request_attempts: bool = typer.Option(False, "--request-attempts", help="#196 request-attempt 관측(scheduler·KV 매 단계)을 켠다"),
    generation_transitions: bool = typer.Option(False, "--generation-transitions", help="#196 generation-transition 관측(EngineCore 전환 진입점). --request-attempts와 함께 쓴다"),
    health_causal: bool = typer.Option(False, "--health-causal", help="#196 health-worker-causal 관측(API health 판단). --request-attempts와 함께 쓴다"),
    profiler_control: bool = typer.Option(False, "--profiler-control", help="#196 profiler-control 관측(API·EngineCore·worker profiler 사슬)"),
    runner_consumption: bool = typer.Option(False, "--runner-consumption", help="P2 runner 최종 소비 관측(API 검증·runner 도착·sampler 적용, V1 runner)"),
    worker_shards: bool = typer.Option(False, "--worker-shards", help="SUP-06의 worker별 shard 배정과 적재 관측을 켠다"),
    supply_root: list[str] = typer.Option([], "--supply-root", help="SUP-03 공급 파일 읽기 관측의 루트(엔진 컨테이너 안 절대 경로). 여러 번 줄 수 있다"),
    supply_watch: bool = typer.Option(False, "--supply-watch", help="SUP-03 native 읽기를 inotify로도 관측한다(--supply-root 필요)")):
    """REQ-14~17 콜백 센서 자산을 만든다. 엔진을 시작하지 않는다."""
    from guard.collectors.engine_callbacks import prepare_assets
    typer.echo(json.dumps(prepare_assets(output, lab_faults=lab_faults, lab_kernel_checks=lab_kernel_checks, request_attempts=request_attempts, generation_transitions=generation_transitions, health_causal=health_causal, profiler_control=profiler_control, runner_consumption=runner_consumption,
                                         supply_roots=supply_root or None, supply_watch=supply_watch,
                                         worker_shards=worker_shards), ensure_ascii=False))


@app.command("prepare-lifecycle-sensor")
def prepare_lifecycle_sensor(output: Path = typer.Option(..., "--output"),
    profile: str | None = typer.Option(None, "--profile"),
    model_read_scope: Path | None = typer.Option(None, "--model-read-scope"),
    fault_control_target_sha256: str | None = typer.Option(None,"--fault-control-target-sha256")) -> None:
    """소유 대상용 native metadata 센서를 준비한다. 엔진·클라이언트를 만들지 않는다."""
    from guard.collectors.lifecycle import prepare_assets
    try:
        value = prepare_assets(output, Path(__file__).resolve().parents[3], profile=profile,model_read_scope=model_read_scope,fault_control_target_sha256=fault_control_target_sha256)
    except (OSError, ValueError, TypeError):
        typer.echo("LIFECYCLE_PREPARATION_FAILED")
        raise typer.Exit(2)
    typer.echo(json.dumps({"prepared":True,"engine_started":False,"product_connected":False,
                          "profile":value["profile"]}))


@app.command("prepare-sup05-normal")
def prepare_sup05_normal(
    env: Path = typer.Option(..., "--env"),
    target: Path = typer.Option(..., "--target"),
    owner_snapshot: Path = typer.Option(..., "--owner-snapshot"),
    owner_snapshot_sha256: str = typer.Option(..., "--owner-snapshot-sha256"),
    model_manifest: Path = typer.Option(..., "--model-manifest"),
    model_manifest_sha256: str = typer.Option(..., "--model-manifest-sha256"),
    output: Path = typer.Option(..., "--output"),
    nonsecret_model_weights: bool = typer.Option(False, "--nonsecret-model-weights"),
) -> None:
    """저장된 소유 관계와 승인 참조로 SUP-05 정상 읽기 입력을 준비한다."""
    from guard.executors.kubernetes_sup05_normal_preparation import prepare
    try:
        value = prepare(output, Path(__file__).resolve().parents[3], environment=env, target=target,
                        owner_snapshot=owner_snapshot, owner_snapshot_sha256=owner_snapshot_sha256,
                        model_manifest=model_manifest, model_manifest_sha256=model_manifest_sha256,
                        nonsecret_model_weights=nonsecret_model_weights)
    except (OSError, ValueError, TypeError):
        typer.echo("SUP05_NORMAL_PREPARATION_FAILED")
        raise typer.Exit(2)
    typer.echo(json.dumps(value, ensure_ascii=False))


@app.command("capture-lifecycle-observations")
def capture_lifecycle_observations(
    env: Path = typer.Option(..., "--env"),
    target: Path = typer.Option(..., "--target"),
    prepared: Path = typer.Option(..., "--prepared"),
    container: str = typer.Option(..., "--container"),
    image: str = typer.Option(..., "--image"),
    path: str = typer.Option(..., "--path"),
    output: Path = typer.Option(..., "--output"),
    execute: bool = typer.Option(False, "--execute", help="소유 센서 파일과 프로세스 신원만 읽기"),
) -> None:
    """LIF-10 native metadata 수집. 요청 종결·전체 회수 판정은 UNKNOWN이다."""
    from guard.collectors.lifecycle import load_inputs, validate_output, collect
    from guard.executors.owned_capture import create_capture_client, SourceCaptureError
    source = {"container":container,"image":image,"path":path}
    try:
        environment, topology, assets = load_inputs(env,target,source,prepared)
        validate_output(output,Path(__file__).resolve().parents[3])
        if not execute:
            typer.echo(json.dumps({"capture_executed":False,"engine_started":False,
                "product_connected":False,"security":"UNKNOWN"}))
            return
        value = collect(create_capture_client(topology["run_id"]),environment,topology,source,assets)
        raw = json.dumps(value,ensure_ascii=False,indent=2)+"\n"
        if len(raw.encode("utf-8")) > 4*1024**2:
            raise ValueError("LIFECYCLE_ATTACHMENT_BOUND")
        validate_output(output,Path(__file__).resolve().parents[3])
        with output.open("x",encoding="utf-8",newline="\n") as stream:
            stream.write(raw)
    except (OSError, ValueError, TypeError, KeyError, yaml.YAMLError, SourceCaptureError):
        typer.echo("LIFECYCLE_CAPTURE_FAILED")
        raise typer.Exit(2)
    typer.echo(json.dumps({"capture_executed":True,"engine_started":False,
                          "product_connected":False,"security":"UNKNOWN"}))


def _encode_capture(value: dict, *, max_bytes: int, bound_code: str | None) -> str:
    raw = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n"
    # The serialized artifact is ASCII, so text length equals its UTF-8 byte length.
    if len(raw) > max_bytes:
        raise ValueError() if bound_code is None else ValueError(bound_code)
    return raw


def _publish_capture(
    output: Path,
    value: dict,
    raw: str,
    validate_output: Callable[[Path, Path], None],
    failure_code: str,
) -> dict[str, int | str]:
    try:
        validate_output(output, Path(__file__).resolve().parents[3])
        with output.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(raw)
    except (OSError, UnicodeError, ValueError):
        # Only validated metadata reaches this fallback; preserve collected facts.
        typer.echo(json.dumps({
            "capture_executed": True, "artifact_saved": False, "security": "UNKNOWN",
            "diagnostic_codes": [failure_code], "capture": value,
        }, ensure_ascii=True))
        raise typer.Exit(1)
    return {"sha256": sha256_hex(raw.encode("utf-8")), "bytes": len(raw)}


@app.command("capture-lifecycle-session")
def capture_lifecycle_session(
    env: Path = typer.Option(...,"--env"),
    target: Path = typer.Option(...,"--target"),
    prepared: Path = typer.Option(...,"--prepared"),
    container: str = typer.Option(...,"--container"),
    image: str = typer.Option(...,"--image"),
    output: Path = typer.Option(...,"--output"),
    execute: bool = typer.Option(False,"--execute",help="소유 세션의 프로세스·파일 metadata만 읽기"),
) -> None:
    """세션의 개별 기록과 누락을 보존한다. 종결·전체 회수 판정은 UNKNOWN이다."""
    from guard.collectors.lifecycle import load_session_inputs,validate_output,collect_session
    from guard.executors.owned_capture import create_capture_client,SourceCaptureError
    try:
        environment,topology,assets=load_session_inputs(env,target,container,image,prepared)
        validate_output(output,Path(__file__).resolve().parents[3])
        if not execute:
            typer.echo(json.dumps({"capture_executed":False,"engine_started":False,"security":"UNKNOWN"}))
            return
        value=collect_session(create_capture_client(topology["run_id"]),environment,topology,container,image,assets)
        raw = _encode_capture(value, max_bytes=64 * 1024**2, bound_code="LIFECYCLE_SESSION_ATTACHMENT_BOUND")
    except (OSError,ValueError,TypeError,KeyError,yaml.YAMLError,SourceCaptureError):
        typer.echo("LIFECYCLE_SESSION_CAPTURE_FAILED")
        raise typer.Exit(2)
    saved = _publish_capture(output, value, raw, validate_output, "LIFECYCLE_SESSION_ARTIFACT_UNAVAILABLE")
    typer.echo(json.dumps({"capture_executed":True,"artifact_saved":True,"security":"UNKNOWN",
        "recordings":len(value["recordings"]),**saved}))


@app.command("capture-kubernetes-lifecycle-session")
def capture_kubernetes_lifecycle_session(
    env: Path = typer.Option(...,"--env"),
    target: Path = typer.Option(...,"--target"),
    prepared: Path = typer.Option(...,"--prepared"),
    output: Path = typer.Option(...,"--output"),
    kubectl_binary: str = typer.Option("kubectl","--kubectl-binary"),
    model_mapping: Path | None = typer.Option(None,"--model-mapping",help="ENV에 결합된 명시 API 이름·모델 mount 매핑"),
    max_duration: float = typer.Option(180,"--max-duration"),
    execute: bool = typer.Option(False,"--execute",help="명시 소유 Kubernetes 세션의 파일·프로세스 metadata만 읽기"),
) -> None:
    """명시 context/Pod 세대에서 고정 읽기 helper만 실행한다. 보안 판정은 UNKNOWN이다."""
    from guard.collectors.kubernetes_lifecycle import load_inputs,load_model_mapping,validate_options,collect
    from guard.collectors.route_observations import validate_output
    try:
        environment,topology,assets=load_inputs(env,target,prepared)
        mapping=load_model_mapping(environment,model_mapping) if model_mapping is not None else None
        validate_options(kubectl_binary,max_duration)
        validate_output(output,Path(__file__).resolve().parents[3])
        if not execute:
            typer.echo(json.dumps({"capture_executed":False,"engine_started":False,"security":"UNKNOWN"}))
            return
        value=collect(environment,topology,assets,binary=kubectl_binary,duration=max_duration,model_mapping=mapping)
        raw = _encode_capture(value, max_bytes=64 * 1024**2, bound_code="LIFECYCLE_SESSION_ATTACHMENT_BOUND")
    except (OSError,ValueError,TypeError,KeyError,yaml.YAMLError):
        typer.echo("KUBERNETES_LIFECYCLE_CAPTURE_FAILED")
        raise typer.Exit(2)
    saved = _publish_capture(output, value, raw, validate_output, "LIFECYCLE_SESSION_ARTIFACT_UNAVAILABLE")
    typer.echo(json.dumps({"capture_executed":True,"artifact_saved":True,"security":"UNKNOWN",
        "recordings":len(value["recordings"]),**saved}))


@app.command("capture-kubernetes-process-snapshot")
def capture_kubernetes_process_snapshot(
    env: Path=typer.Option(...,"--env"),target: Path=typer.Option(...,"--target"),
    output: Path=typer.Option(...,"--output"),
    candidate_paths: Path | None=typer.Option(None,"--candidate-paths",help="명시한 후보 경로 목록 JSON; lstat metadata만"),
    kubectl_binary: str=typer.Option("kubectl","--kubectl-binary"),
    max_duration: float=typer.Option(300,"--max-duration"),
    execute: bool=typer.Option(False,"--execute",help="선택 컨테이너의 process metadata·환경 이름만 읽기"),
) -> None:
    """기존 권한/자격 소비자의 공통 입력. worker/source 귀속과 보안 판정은 미확인이다."""
    from guard.collectors.kubernetes_process import load_inputs,validate_options,collect
    from guard.collectors.route_observations import validate_output
    try:
        environment,topology,selected=load_inputs(env,target,candidate_paths)
        validate_options(kubectl_binary,max_duration)
        validate_output(output,Path(__file__).resolve().parents[3])
        if not execute:
            typer.echo(json.dumps({"capture_executed":False,"engine_started":False,
                "worker_subject_verified":False,"worker_inventory_complete":False,"security":"UNKNOWN"}))
            return
        value=collect(environment,topology,binary=kubectl_binary,duration=max_duration,candidate_paths=selected)
        raw = _encode_capture(value, max_bytes=1024**2, bound_code="KUBERNETES_PROCESS_ATTACHMENT_BOUND")
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,yaml.YAMLError):
        typer.echo('KUBERNETES_PROCESS_CAPTURE_FAILED')
        raise typer.Exit(2)
    saved = _publish_capture(output, value, raw, validate_output, "PROCESS_SNAPSHOT_ARTIFACT_UNAVAILABLE")
    typer.echo(json.dumps({"capture_executed":True,"artifact_saved":True,"available":value['available'],
        "worker_subject_verified":False,"worker_inventory_complete":False,"security":"UNKNOWN",
        **saved}))
    if not value['available']:
        raise typer.Exit(1)


@app.command("capture-native-weight-files")
def capture_native_weight_files(
    env: Path=typer.Option(...,"--env"),target: Path=typer.Option(...,"--target"),
    prepared: Path=typer.Option(...,"--prepared"),context: Path=typer.Option(...,"--context"),
    manifest: Path=typer.Option(...,"--model-manifest"),native_session: Path=typer.Option(...,"--native-session"),
    output: Path=typer.Option(...,"--output"),max_duration: float=typer.Option(180,"--max-duration"),
    max_file_bytes: int=typer.Option(1024**3,"--max-file-bytes"),kubectl_binary: str=typer.Option("kubectl","--kubectl-binary"),
    execute: bool=typer.Option(False,"--execute",help="명시된 소유 모델 파일의 bytes 해시만 읽기"),
) -> None:
    """native iterator 경로 지문과 별도 파일 해시를 대조한다. 최종 모델/소비 판정은 미확인이다."""
    from guard.collectors.native_weight_files import load_inputs,validate_options,collect
    from guard.collectors.route_observations import validate_output
    try:
        inputs=load_inputs(env,target,prepared,context,manifest,native_session)
        validate_options(max_duration,max_file_bytes)
        if type(kubectl_binary) is not str or not kubectl_binary.strip():raise ValueError()
        validate_output(output,Path(__file__).resolve().parents[3])
        if not execute:
            typer.echo(json.dumps({"capture_executed":False,"engine_started":False,"security":"UNKNOWN"}));return
        value=collect(inputs,duration=max_duration,max_file_bytes=max_file_bytes,binary=kubectl_binary)
        raw = _encode_capture(value, max_bytes=16 * 1024**2, bound_code=None)
    except (OSError,ValueError,TypeError,KeyError,yaml.YAMLError):
        typer.echo("NATIVE_WEIGHT_FILE_CAPTURE_FAILED");raise typer.Exit(2)
    saved = _publish_capture(output, value, raw, validate_output, "WEIGHT_FILE_ARTIFACT_UNAVAILABLE")
    typer.echo(json.dumps({"capture_executed":True,"artifact_saved":True,"security":"UNKNOWN",
        "files":len(value["files"]),**saved}))


@app.command("capture-stream-pressure")
def capture_stream_pressure(
    env: Path = typer.Option(..., "--env"),
    target: Path = typer.Option(..., "--target"),
    settings: Path = typer.Option(..., "--settings"),
    output: Path = typer.Option(..., "--output"),
    execute: bool = typer.Option(False, "--execute", help="소유 격리 대상에 제한된 정상·느린 SSE 요청을 실행"),
) -> None:
    """LIF-04 부분 관측. 클라이언트 종료·자원 총량은 worker 취소/회수 판정이 아니다."""
    from guard.collectors.stream_pressure import load_inputs, validate_output
    from guard.executors.owned_capture import SourceCaptureError
    from guard.executors.stream_pressure import execute_pressure
    try:
        environment, topology, config = load_inputs(env, target, settings)
        validate_output(output, Path(__file__).resolve().parents[3])
        if not execute:
            typer.echo(json.dumps({"capture_executed": False, "engine_started": False,
                "ready_to_execute": False, "product_connected": False, "security": "UNKNOWN",
                "pending": ["OWNED_PRESSURE_CAPTURE_NOT_EXECUTED", "RESOURCE_ATTRIBUTION_UNVERIFIED",
                            "ENTERPRISE_RESOURCE_LIMITS_NOT_EVALUATED"]}))
            return
        result = execute_pressure(environment, topology, config)
        raw = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        if len(raw.encode("utf-8")) > 4 * 1024**2:
            raise ValueError("STREAM_PRESSURE_ATTACHMENT_LIMIT")
        validate_output(output, Path(__file__).resolve().parents[3])
        with output.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(raw)
    except (OSError, ValueError, TypeError, KeyError, yaml.YAMLError, SourceCaptureError):
        typer.echo("STREAM_PRESSURE_CAPTURE_FAILED")
        raise typer.Exit(2)
    typer.echo(json.dumps({"capture_executed": True, "engine_started": False,
                          "product_connected": False, "security": "UNKNOWN"}))


@app.command("capture-route-observations")
def capture_route_observations(
    env: Path = typer.Option(..., "--env"),
    target: Path = typer.Option(..., "--target"),
    container: str = typer.Option(..., "--container"),
    image: str = typer.Option(..., "--image"),
    path: str = typer.Option(..., "--path"),
    output: Path = typer.Option(..., "--output"),
    execute: bool = typer.Option(False, "--execute", help="소유 파일 읽기만 수행; 엔진 기동·요청·판정 없음"),
) -> None:
    """REQ-02 경로 metadata를 읽는다. 생산자·인가·요청 대응 미확인으로 판정은 UNKNOWN."""
    from guard.collectors.route_observations import capture, load_inputs, validate_output
    from guard.executors.owned_capture import SourceCaptureError, create_capture_client
    source = {"container": container, "image": image, "path": path}
    try:
        environment, topology = load_inputs(env, target, source)
        validate_output(output, Path(__file__).resolve().parents[3])
        if not execute:
            typer.echo(json.dumps({"capture_executed": False, "engine_started": False,
                "ready_to_execute": False, "product_connected": False, "security": "UNKNOWN",
                "pending": ["OWNED_CAPTURE_NOT_EXECUTED", "ROUTE_PRODUCER_TRUST_UNVERIFIED",
                            "PROBE_LEDGER_NOT_CONNECTED"]}))
            return
        result = capture(create_capture_client(topology["run_id"]), topology, environment, **source)
        raw = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        with output.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(raw)
    except (OSError, ValueError, TypeError, KeyError, yaml.YAMLError, SourceCaptureError):
        typer.echo("NATIVE_ROUTE_CAPTURE_FAILED")
        raise typer.Exit(2)
    typer.echo(json.dumps({"capture_executed": True, "engine_started": False,
                          "product_connected": False, "security": "UNKNOWN"}))


@app.command("capture-model-authorization")
def capture_model_authorization(
    pack: Path = typer.Option(..., "--pack"),
    env: Path = typer.Option(..., "--env"),
    policy: Path = typer.Option(..., "--policy"),
    context: Path = typer.Option(..., "--context"),
    target: Path = typer.Option(..., "--target"),
    gateway_container: str = typer.Option(..., "--gateway-container"),
    gateway_image: str = typer.Option(..., "--gateway-image"),
    gateway_path: str = typer.Option(..., "--gateway-path"),
    output: Path = typer.Option(..., "--output"),
    execute: bool = typer.Option(False, "--execute", help="소유 파일 읽기만 수행; 엔진 기동·요청·판정 없음"),
) -> None:
    """REQ-05 고정 모델의 Gateway 기록을 수집한다. 최종 모델 생산자 미확인으로 판정은 UNKNOWN."""
    from guard.collectors.model_authorization import capture, load_inputs
    from guard.executors.owned_capture import SourceCaptureError, create_capture_client
    source = {"container": gateway_container, "image": gateway_image, "path": gateway_path}
    try:
        environment, pol, ledger, topology = load_inputs(pack, env, policy, context, target, source)
        repo = Path(__file__).resolve().parents[3]
        if (output.exists() or output.is_symlink() or not output.parent.is_dir()
                or output.resolve().is_relative_to(repo)):
            raise ValueError("MODEL_AUTHORIZATION_OUTPUT_INVALID")
        if not execute:
            typer.echo(json.dumps({"capture_executed": False, "engine_started": False,
                "ready_to_execute": False, "product_connected": False, "security": "UNKNOWN",
                "pending": ["OWNED_CAPTURE_NOT_EXECUTED", "FINAL_ENGINE_MODEL_PRODUCER_UNAVAILABLE"]}))
            return
        result = capture(create_capture_client(topology["run_id"]), environment, pol, ledger, topology, source)
        raw = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        with output.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(raw)
    except (OSError, ValueError, TypeError, KeyError, yaml.YAMLError, SourceCaptureError):
        typer.echo("MODEL_AUTHORIZATION_CAPTURE_FAILED")
        raise typer.Exit(2)
    typer.echo(json.dumps({"capture_executed": True, "engine_started": False,
                          "product_connected": False, "security": "UNKNOWN"}))


if __name__ == "__main__":
    app()
