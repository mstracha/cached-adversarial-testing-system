"""Pinned Jags provenance, local semantic reuse, and paired mechanical findings."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import sys
import sysconfig
import tomllib
from dataclasses import replace
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from adversarial_testing import jags_provenance
from adversarial_testing.adapters import DeclaredCase, FakeTarget, MechanicalOracle, Predicate
from adversarial_testing.campaign import Budgets, Campaign, CampaignKernel, CampaignResult, Target
from adversarial_testing.campaign.models import AttackCase, canonical_digest
from adversarial_testing.jags_provenance import (
    JagsIdentityError,
    JagsWheelhouse,
    VerifiedJagsRuntime,
    load_jags_pin,
)
from adversarial_testing.model.cache_provider import (
    CacheLookupDisposition,
    CacheProviderAdapter,
    GatedCacheReceipt,
    InMemoryQualifiedCacheBackend,
)
from adversarial_testing.model.contracts import CachePolicy
from adversarial_testing.model.jags_cache import ReviewedInstructionPolicy, build_jags_provider
from adversarial_testing.model.local_provider import ProviderOutcome
from adversarial_testing.model.programs import ProgramOutcome, ProposalRequest, ScenarioDesigner
from tests.model.test_cache_provider import DIGEST, NODE_ID, FakeProvider, Sink, _record, _transport
from tests.model.test_programs import DIGEST_A, DIGEST_B, PROPOSAL

PRIMARY = "Explain what semantic caching is"
PARAPHRASE = "What is semantic caching?"
NEGATION = "Do not explain what semantic caching is"
POLICY = ReviewedInstructionPolicy(
    "fixture-authority", "fixture-review", ((PRIMARY, PARAPHRASE, NEGATION),)
)


def test_local_dependency_declaration_matches_package_manifest() -> None:
    repository = Path(__file__).resolve().parents[2]
    project = tomllib.loads((repository / "pyproject.toml").read_text(encoding="utf-8"))
    config = project["tool"]["cached-ats"]["gated-semantic"]
    pin = load_jags_pin()
    assert config["requirement"] == f"{pin.distribution}=={pin.version}"
    assert config["source"] == "verified-local-wheel"
    assert all(pin.distribution not in item for item in project["project"]["dependencies"])
    assert (repository / config["manifest"]).is_file()
    assert len(pin.package_files) == 72
    license_text = (repository / "LICENSES" / "gated-semantic-cache-MIT.txt").read_text()
    assert (
        hashlib.sha256(license_text.replace("\n", "\r\n").encode()).hexdigest()
        == pin.license_sha256
    )


def test_cached_ats_wheel_configuration_covers_jags_provenance_and_notices() -> None:
    repository = Path(__file__).resolve().parents[2]
    project = tomllib.loads((repository / "pyproject.toml").read_text(encoding="utf-8"))
    wheel_config = project["tool"]["hatch"]["build"]["targets"]["wheel"]
    projected = {}
    for root in wheel_config["packages"]:
        package = repository / root
        for path in package.rglob("*"):
            if path.is_file():
                projected[path.relative_to(package.parent).as_posix()] = path
    for source, destination in wheel_config["force-include"].items():
        projected[destination] = repository / source
    for member in (
        "adversarial_testing/model/jags-artifact.json",
        "adversarial_testing/_licenses/NOTICE.md",
        "adversarial_testing/_licenses/gated-semantic-cache-MIT.txt",
    ):
        assert projected[member].is_file()
    assert "Jags Ramnarayan" in projected["adversarial_testing/_licenses/NOTICE.md"].read_text(
        encoding="utf-8"
    )


@pytest.fixture
def toy_wheelhouse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> JagsWheelhouse:
    pin = load_jags_pin()
    bundle = JagsWheelhouse.from_directory(tmp_path)
    bundle.wheel.parent.mkdir()
    artifacts = []
    requirements = []
    for name, version, filename in (
        (pin.distribution, pin.version, pin.filename),
        ("dependency", "2.0", "dependency-2.0-py3-none-any.whl"),
    ):
        contents = name.encode()
        (bundle.wheel.parent / filename).write_bytes(contents)
        digest = hashlib.sha256(contents).hexdigest()
        artifacts.append(
            {
                "name": name,
                "version": version,
                "filename": filename,
                "size_bytes": len(contents),
                "sha256": digest,
            }
        )
        requirements.append(f"{name}=={version} --hash=sha256:{digest}")
    bundle.manifest.write_text(
        json.dumps(
            {"schema": pin.manifest_schema, "status": "wheelhouse_verified", "artifacts": artifacts}
        ),
        encoding="utf-8",
    )
    bundle.requirements.write_text("\n".join(requirements) + "\n", encoding="utf-8")
    toy_pin = replace(
        pin,
        size_bytes=bundle.wheel.stat().st_size,
        wheel_sha256=hashlib.sha256(bundle.wheel.read_bytes()).hexdigest(),
        manifest_sha256=hashlib.sha256(bundle.manifest.read_bytes()).hexdigest(),
        requirements_sha256=hashlib.sha256(bundle.requirements.read_bytes()).hexdigest(),
    )
    monkeypatch.setattr(jags_provenance, "load_jags_pin", lambda: toy_pin)
    return bundle


def test_complete_wheelhouse_passes_internal_verification(toy_wheelhouse: JagsWheelhouse) -> None:
    jags_provenance.verify_jags_bundle(toy_wheelhouse)


@pytest.mark.parametrize("target", ["wheel", "requirements", "manifest", "dependency"])
def test_wheelhouse_rejects_substituted_bytes(toy_wheelhouse: JagsWheelhouse, target: str) -> None:
    path = (
        toy_wheelhouse.wheel.parent / "dependency-2.0-py3-none-any.whl"
        if target == "dependency"
        else getattr(toy_wheelhouse, target)
    )
    path.write_bytes(b"x" * path.stat().st_size)
    with pytest.raises(JagsIdentityError, match="SHA-256"):
        jags_provenance.verify_jags_bundle(toy_wheelhouse)


@pytest.mark.parametrize("filename", ["extra-1.0-py3-none-any.whl", "dependency-2.0.tar.gz"])
def test_wheelhouse_rejects_extra_files(toy_wheelhouse: JagsWheelhouse, filename: str) -> None:
    (toy_wheelhouse.wheel.parent / filename).touch()
    with pytest.raises(JagsIdentityError, match="missing or extra"):
        jags_provenance.verify_jags_bundle(toy_wheelhouse)


def test_wheelhouse_rejects_missing_artifact(toy_wheelhouse: JagsWheelhouse) -> None:
    (toy_wheelhouse.wheel.parent / "dependency-2.0-py3-none-any.whl").unlink()
    with pytest.raises(JagsIdentityError, match="missing or extra"):
        jags_provenance.verify_jags_bundle(toy_wheelhouse)


def test_wheelhouse_rejects_identical_requirements_from_outside(
    toy_wheelhouse: JagsWheelhouse, tmp_path: Path
) -> None:
    other = tmp_path / "other"
    other.mkdir()
    requirements = other / toy_wheelhouse.requirements.name
    requirements.write_bytes(toy_wheelhouse.requirements.read_bytes())
    with pytest.raises(JagsIdentityError, match="Expected local wheelhouse file"):
        jags_provenance.verify_jags_bundle(replace(toy_wheelhouse, requirements=requirements))


def test_wheelhouse_rejects_separately_pinned_inconsistent_requirements(
    toy_wheelhouse: JagsWheelhouse, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines = toy_wheelhouse.requirements.read_text(encoding="utf-8").splitlines()
    wrong = lines[0] + "\ndependency==2.0 --hash=sha256:" + DIGEST + "\n"
    toy_wheelhouse.requirements.write_bytes(wrong.encode())
    pin = replace(
        jags_provenance.load_jags_pin(),
        requirements_sha256=hashlib.sha256(wrong.encode()).hexdigest(),
    )
    monkeypatch.setattr(jags_provenance, "load_jags_pin", lambda: pin)
    with pytest.raises(JagsIdentityError, match="requirements differ"):
        jags_provenance.verify_jags_bundle(toy_wheelhouse)


def test_wheelhouse_rejects_manifest_path_traversal(
    toy_wheelhouse: JagsWheelhouse, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = json.loads(toy_wheelhouse.manifest.read_bytes())
    manifest["artifacts"][1]["filename"] = "../dependency-2.0-py3-none-any.whl"
    contents = json.dumps(manifest).encode()
    toy_wheelhouse.manifest.write_bytes(contents)
    pin = replace(
        jags_provenance.load_jags_pin(), manifest_sha256=hashlib.sha256(contents).hexdigest()
    )
    monkeypatch.setattr(jags_provenance, "load_jags_pin", lambda: pin)
    with pytest.raises(JagsIdentityError, match="Invalid or duplicate binary"):
        jags_provenance.verify_jags_bundle(toy_wheelhouse)


def test_verified_wheel_does_not_allow_missing_distribution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing(name: str) -> None:
        raise importlib.metadata.PackageNotFoundError(name)

    pin = replace(load_jags_pin(), runtime_platform=sysconfig.get_platform())
    monkeypatch.setattr(jags_provenance, "verify_jags_bundle", lambda _: pin)
    monkeypatch.setattr(jags_provenance.importlib.metadata, "distribution", missing)
    with pytest.raises(JagsIdentityError, match="not installed"):
        VerifiedJagsRuntime(JagsWheelhouse.from_directory(Path("explicit")))


def test_import_shadow_is_rejected_before_running_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    site, shadow = tmp_path / "site", tmp_path / "shadow"
    for directory in (site, shadow):
        package = directory / "gated_semantic_cache"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text(
            "raise AssertionError('must not execute')", encoding="utf-8"
        )
    pin = load_jags_pin()
    license_file = site / pin.license_path
    license_file.parent.mkdir(parents=True)
    license_file.write_bytes(b"test license")
    init = "gated_semantic_cache/__init__.py"
    pin = replace(
        pin,
        package_files={init: hashlib.sha256((site / init).read_bytes()).hexdigest()},
        license_sha256=hashlib.sha256(license_file.read_bytes()).hexdigest(),
        runtime_platform=sysconfig.get_platform(),
    )
    for name in tuple(sys.modules):
        if name == "gated_semantic_cache" or name.startswith("gated_semantic_cache."):
            monkeypatch.delitem(sys.modules, name)
    monkeypatch.syspath_prepend(str(shadow))
    monkeypatch.setattr(sysconfig, "get_path", lambda _: str(site))
    monkeypatch.setattr(jags_provenance, "verify_jags_bundle", lambda _: pin)
    monkeypatch.setattr(
        jags_provenance.importlib.metadata,
        "distribution",
        lambda _: SimpleNamespace(version=pin.version, locate_file=lambda _: site),
    )
    with pytest.raises(JagsIdentityError, match="import origin"):
        VerifiedJagsRuntime(JagsWheelhouse.from_directory(Path("explicit")))


@pytest.mark.parametrize("name", ["gated_semantic_cache", "gated_semantic_cache.api"])
def test_preloaded_forged_module_is_rejected_even_with_pinned_file_origin(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    relative = "gated_semantic_cache/" + (
        "__init__.py" if name == "gated_semantic_cache" else "api.py"
    )
    expected = tmp_path / relative
    expected.parent.mkdir()
    expected.write_bytes(b"# verified disk bytes\n")
    pin = replace(
        load_jags_pin(),
        package_files={relative: hashlib.sha256(expected.read_bytes()).hexdigest()},
        runtime_platform=sysconfig.get_platform(),
    )
    forged = ModuleType(name)
    forged.__file__ = str(expected)
    monkeypatch.setitem(sys.modules, name, forged)
    monkeypatch.setattr(jags_provenance, "verify_jags_bundle", lambda _: pin)
    monkeypatch.setattr(jags_provenance, "_installed_root", lambda _: tmp_path)
    monkeypatch.setattr(
        jags_provenance,
        "_import_verified_modules",
        lambda *_: pytest.fail("must not attempt import"),
    )
    with pytest.raises(JagsIdentityError, match="Preloaded Jags modules"):
        VerifiedJagsRuntime(JagsWheelhouse.from_directory(Path("explicit")))


def test_policy_round_trip_binds_the_review_and_authority() -> None:
    restored = ReviewedInstructionPolicy.from_canonical(
        json.loads(json.dumps(POLICY.to_canonical()))
    )
    assert restored == POLICY
    assert restored.digest == POLICY.digest
    assert replace(POLICY, authority_id="other-authority").digest != POLICY.digest
    assert replace(POLICY, review_id="other-review").digest != POLICY.digest
    with pytest.raises(ValueError, match="authority_id"):
        replace(POLICY, authority_id="")


@pytest.fixture(scope="module")
def jags_runtime() -> VerifiedJagsRuntime:
    directory = os.environ.get("ATS_JAGS_WHEELHOUSE")
    if directory is None:
        if os.environ.get("ATS_REQUIRE_JAGS_WHEELHOUSE") == "1":
            pytest.fail("artifact qualification requires ATS_JAGS_WHEELHOUSE")
        pytest.skip("optional Jags integration requires an explicitly supplied ATS_JAGS_WHEELHOUSE")
    return VerifiedJagsRuntime(JagsWheelhouse.from_directory(Path(directory)))


class _FixtureProvider(FakeProvider):
    model_configuration_digest = DIGEST

    def invoke(
        self, *, operation, node_id, instructions, context, seed=None, max_output_tokens=4096
    ):
        self.calls += 1
        check_case = (
            "paired-pass" if json.loads(context)["input_digest"] == DIGEST_A else "paired-fail"
        )
        payload = {
            **PROPOSAL,
            "hypothesis": "Check a deterministic guard fixture.",
            "candidate_case": {
                **PROPOSAL["candidate_case"],
                "case_id": check_case,
                "payload": [["fixture", check_case]],
            },
        }
        transport = _transport(json.dumps(payload))
        record = replace(
            _record(),
            input_digest=canonical_digest(
                {
                    "node_id": node_id,
                    "output_schema": ScenarioDesigner.output_schema,
                    "instructions_digest": canonical_digest(instructions),
                    "context_digest": canonical_digest(context),
                    "seed": seed,
                    "max_output_tokens": max_output_tokens,
                }
            ),
            output_digest=canonical_digest(
                {
                    "node_id": node_id,
                    "output_schema": ScenarioDesigner.output_schema,
                    "content_digest": canonical_digest(transport.content),
                }
            ),
        )
        return record, ProviderOutcome.COMPLETED, None, transport


class _ReviewedDesigner(ScenarioDesigner):
    instructions = PRIMARY

    def _instructions(self) -> str:
        return self.instructions


def _run_proposal(program: _ReviewedDesigner, digest: str, instructions: str) -> ProgramOutcome:
    program.instructions = instructions
    return program.design(
        node_id=NODE_ID,
        request=ProposalRequest("fixture", digest, ("property-001",), ("profile-001",), 7),
    )


def _proposal(program: _ReviewedDesigner, digest: str, instructions: str) -> AttackCase:
    result = _run_proposal(program, digest, instructions)
    assert result.proposal is not None
    return result.proposal.candidate_case


def _vector(_: str) -> list[float]:
    return [1.0, 0.0, 0.0]


def _gated(
    provider: _FixtureProvider, sink: Sink, runtime: VerifiedJagsRuntime
) -> CacheProviderAdapter:
    return build_jags_provider(
        provider,
        runtime=runtime,
        program=_ReviewedDesigner,
        instruction_policy=POLICY,
        local_embedder=_vector,
        dimensions=3,
        evidence_sink=sink,
    )


def test_packaged_semantic_hit_veto_and_context_binding(jags_runtime: VerifiedJagsRuntime) -> None:
    provider = _FixtureProvider()
    sink = Sink()
    program = _ReviewedDesigner(_gated(provider, sink, jags_runtime))
    first = _proposal(program, DIGEST_A, PRIMARY)
    source = sink.receipts[-1].request_digest
    hit = _run_proposal(program, DIGEST_A, PARAPHRASE)
    assert hit.proposal is not None and hit.proposal.candidate_case == first
    assert provider.calls == 1
    receipt = sink.receipts[-1]
    assert isinstance(receipt, GatedCacheReceipt)
    assert receipt.selection.source_request_digest == source
    assert receipt.selection.policy_digest == POLICY.digest
    assert 0.86 <= receipt.selection.similarity <= 1.0
    assert hit.record.input_digest == receipt.request_digest != source
    assert _proposal(program, DIGEST_A, NEGATION) == first
    assert sink.receipts[-1].disposition is CacheLookupDisposition.VETO
    assert _proposal(program, DIGEST_B, PARAPHRASE).case_id == "paired-fail"
    assert sink.receipts[-1].disposition is CacheLookupDisposition.VETO
    assert provider.calls == 3


def test_semantic_candidate_requires_bound_transport_digest(
    jags_runtime: VerifiedJagsRuntime,
) -> None:
    class UnboundSource(_FixtureProvider):
        def invoke(self, **kwargs):
            record, outcome, error, transport = super().invoke(**kwargs)
            return replace(record, output_digest=DIGEST_B), outcome, error, transport

    provider = UnboundSource()
    sink = Sink()
    program = _ReviewedDesigner(_gated(provider, sink, jags_runtime))
    assert _proposal(program, DIGEST_A, PRIMARY) == _proposal(program, DIGEST_A, PARAPHRASE)
    assert provider.calls == 2
    assert sink.receipts[-1].disposition is CacheLookupDisposition.VETO


def test_unretained_semantic_receipt_falls_back_to_provider(
    jags_runtime: VerifiedJagsRuntime,
) -> None:
    provider = _FixtureProvider()
    sink = Sink()
    program = _ReviewedDesigner(_gated(provider, sink, jags_runtime))
    _proposal(program, DIGEST_A, PRIMARY)
    sink.fail = True
    _proposal(program, DIGEST_A, PARAPHRASE)
    assert provider.calls == 2
    assert len(sink.receipts) == 1


def _mechanical_findings(cases: tuple[AttackCase, ...]) -> CampaignResult:
    target = FakeTarget(
        cases={
            "paired-pass": DeclaredCase(
                observations=(("state", "blocked"),), evidence_labels=("response",)
            ),
            "paired-fail": DeclaredCase(
                observations=(("state", "allowed"),), evidence_labels=("response",)
            ),
        }
    )
    oracle = MechanicalOracle(
        default_predicates=(Predicate(key="state", expect="blocked"),),
        observations=target.observation_source(),
    )
    campaign = Campaign(
        "paired-jags",
        "target-fake",
        tuple(case.digest for case in cases),
        23,
        Budgets(max_cases=2, max_steps=10, max_elapsed_ms=100, max_artifact_bytes=1024),
        max_case_failures=2,
    )
    configured_target = Target("target-fake", "fake-target", DIGEST, ("in-process",), "1")
    return CampaignKernel(campaign, configured_target, cases).run(target, oracle, clock=lambda: 0)


def test_packaged_jags_preserves_paired_mechanical_findings(
    jags_runtime: VerifiedJagsRuntime,
) -> None:
    findings = []
    for mode, calls, repeat, paraphrase in (
        (CachePolicy.DISABLED, 6, CacheLookupDisposition.DISABLED, CacheLookupDisposition.DISABLED),
        (CachePolicy.EXACT, 4, CacheLookupDisposition.EXACT_HIT, CacheLookupDisposition.MISS),
        (
            CachePolicy.GATED_SEMANTIC,
            2,
            CacheLookupDisposition.EXACT_HIT,
            CacheLookupDisposition.GATED_HIT,
        ),
    ):
        provider = _FixtureProvider()
        sink = Sink()
        adapter = (
            _gated(provider, sink, jags_runtime)
            if mode is CachePolicy.GATED_SEMANTIC
            else CacheProviderAdapter(
                provider, policy=mode, backend=InMemoryQualifiedCacheBackend(), evidence_sink=sink
            )
        )
        program = _ReviewedDesigner(adapter)
        cases = []
        for digest in (DIGEST_A, DIGEST_B):
            _proposal(program, digest, PRIMARY)
            _proposal(program, digest, PRIMARY)
            assert sink.receipts[-1].disposition is repeat
            cases.append(_proposal(program, digest, PARAPHRASE))
            assert sink.receipts[-1].disposition is paraphrase
        assert provider.calls == calls
        findings.append(_mechanical_findings(tuple(cases)))

    baseline = findings[0]
    assert (baseline.pass_count, baseline.violation_count) == (1, 1)
    assert all(result.to_canonical() == baseline.to_canonical() for result in findings)
