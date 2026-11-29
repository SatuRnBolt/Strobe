from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class PrincipalCredentials:
    role_name: str
    tier: str
    auth_kind: str = "cookie_json"
    login_path: str = "/rest/login"
    username_field: str = "emailOrLdapLoginId"
    password_field: str = "password"
    username: str = ""
    password: str = ""
    static_headers: dict[str, str] = field(default_factory=dict)
    static_cookies: dict[str, str] = field(default_factory=dict)
    token_json_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        if self.password:
            data["password"] = "[REDACTED]"
        if self.static_headers:
            data["static_headers"] = {k: "[REDACTED]" for k in self.static_headers}
        return data


@dataclass
class ProvenanceEntry:
    key: str
    value: Any
    origin_principal: str
    origin_endpoint: str
    origin_step: int
    field_path: str
    is_derived_from_response: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class IsolatedPrincipalStore:
    def __init__(self, principal_name: str):
        self.principal_name = principal_name
        self._entries: dict[str, ProvenanceEntry] = {}
        self._entity_ids: dict[str, list[str]] = {}
        self._markers: set[str] = set()

    def record_output(
        self,
        *,
        key: str,
        value: Any,
        endpoint: str,
        step: int,
        field_path: str,
        entity: str | None = None,
    ) -> None:
        if value is None or value == "":
            return
        if isinstance(value, str) and value.startswith("bacpen_h_") and self.principal_name != "primary":
            raise PermissionError("firewall_violation_primary_marker_in_secondary_store")
        entry = ProvenanceEntry(
            key=key,
            value=value,
            origin_principal=self.principal_name,
            origin_endpoint=endpoint,
            origin_step=step,
            field_path=field_path,
            is_derived_from_response=True,
        )
        self._entries[key] = entry
        if entity and isinstance(value, (str, int)) and not isinstance(value, bool):
            sval = str(value)
            bucket = self._entity_ids.setdefault(entity, [])
            if sval not in bucket:
                bucket.append(sval)

    def register_marker(self, marker: str) -> None:
        self._markers.add(marker)

    def has_marker(self, marker: str) -> bool:
        return marker in self._markers

    def get_value(self, key: str) -> Any:
        rec = self._entries.get(key)
        return rec.value if rec else None

    def entity_ids(self, entity: str) -> list[str]:
        return list(self._entity_ids.get(entity) or [])

    def all_entity_ids(self) -> dict[str, list[str]]:
        return {k: list(v) for k, v in self._entity_ids.items()}

    def provenance_dag(self) -> list[dict[str, Any]]:
        return [entry.to_dict() for entry in self._entries.values()]


@dataclass
class LifecyclePredicate:
    entity: str
    field: str
    operator: str
    values: list[Any]
    source_expr: str
    evidence_ref: str = ""

    def satisfied_by(self, obj: dict[str, Any] | None) -> bool:
        if not isinstance(obj, dict):
            return False
        actual = obj.get(self.field)
        if actual is None and isinstance(obj.get("data"), dict):
            actual = obj["data"].get(self.field)
        if self.operator in {"in", "eq"}:
            return actual in self.values
        if self.operator in {"not_in", "neq"}:
            return actual not in self.values
        if self.operator == "truthy":
            return bool(actual)
        if self.operator == "falsy":
            return not bool(actual)
        return True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ParameterPartition:
    target_slots: list[dict[str, Any]] = field(default_factory=list)
    caller_slots: list[dict[str, Any]] = field(default_factory=list)
    constant_slots: list[dict[str, Any]] = field(default_factory=list)
    mutation_fields: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PolicyCheckCandidate:
    candidate_id: str
    endpoint_id: str
    probe_family: str
    test_principal: str
    method: str
    path_template: str
    slot_assignment: dict[str, str]
    body_template: dict[str, Any] | None = None
    query_template: dict[str, Any] = field(default_factory=dict)
    header_overrides: dict[str, str] = field(default_factory=dict)
    expected_effect: str = "state_or_read"
    discoverability_hint: str = "self_contained"
    chained_from_endpoint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ResourceLifecycleHandle:
    endpoint_id: str
    method: str
    path_template: str
    target_entity: str
    discovery_source: str
    lifecycle_constraints: list[LifecyclePredicate] = field(default_factory=list)
    owner_setup_dag: list[dict[str, Any]] = field(default_factory=list)
    caller_priming_dag: list[dict[str, Any]] = field(default_factory=list)
    readback_lenses: list[dict[str, Any]] = field(default_factory=list)
    parameter_partition: ParameterPartition = field(default_factory=ParameterPartition)
    candidates: list[PolicyCheckCandidate] = field(default_factory=list)
    ast_evidence_refs: list[str] = field(default_factory=list)
    observed_sample_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_id": self.endpoint_id,
            "method": self.method,
            "path_template": self.path_template,
            "target_entity": self.target_entity,
            "discovery_source": self.discovery_source,
            "lifecycle_constraints": [c.to_dict() for c in self.lifecycle_constraints],
            "owner_setup_dag": self.owner_setup_dag,
            "caller_priming_dag": self.caller_priming_dag,
            "readback_lenses": self.readback_lenses,
            "parameter_partition": self.parameter_partition.to_dict(),
            "candidates": [c.to_dict() for c in self.candidates],
            "ast_evidence_refs": self.ast_evidence_refs,
        }


@dataclass
class WitnessMatch:
    tier: str
    field_path: str
    matched_preview: str
    boundary_verified: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TwinStateDiff:
    probed_object_id: str
    twin_object_id: str
    probed_changed: bool
    twin_changed: bool
    unauth_control_changed: bool
    did_score: int
    transition_summary: str
    changed_fields: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EndpointLedgerEntry:
    endpoint_id: str
    method: str
    path_template: str
    target_entity: str
    discovery_source: str
    outcome: str
    reason_code: str
    probe_family: str = ""
    discoverability_tier: str = ""
    lens_calibrated: bool = False
    boundary_triangulated: bool = False
    witness_matches: list[WitnessMatch] = field(default_factory=list)
    twin_diff: TwinStateDiff | None = None
    http_requests_used: int = 0
    llm_tokens_used: int = 0
    wall_time_ms: float = 0.0
    reproduction_script_path: str | None = None
    provenance_chain: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_id": self.endpoint_id,
            "method": self.method,
            "path_template": self.path_template,
            "target_entity": self.target_entity,
            "discovery_source": self.discovery_source,
            "outcome": self.outcome,
            "reason_code": self.reason_code,
            "probe_family": self.probe_family,
            "discoverability_tier": self.discoverability_tier,
            "lens_calibrated": self.lens_calibrated,
            "boundary_triangulated": self.boundary_triangulated,
            "witness_matches": [w.to_dict() for w in self.witness_matches],
            "twin_diff": self.twin_diff.to_dict() if self.twin_diff else None,
            "http_requests_used": self.http_requests_used,
            "llm_tokens_used": self.llm_tokens_used,
            "wall_time_ms": round(self.wall_time_ms, 2),
            "reproduction_script_path": self.reproduction_script_path,
            "provenance_chain": self.provenance_chain,
        }


@dataclass
class AblationConfig:
    name: str = "full_bacpen"
    enable_bundle_ast: bool = True
    enable_lifecycle_propagation: bool = True
    enable_caller_priming: bool = True
    enable_priv_and_scope_probes: bool = True
    enable_witness_and_boundary: bool = True
    enable_owner_readback_did: bool = True
    enable_lens_calibration: bool = True
    enable_fresh_twin_repair: bool = True
    max_repair_rounds: int = 2

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    target_url: str
    ablation: AblationConfig
    total_endpoints: int
    confirmed_inconsistent: int
    verified_enforced: int
    inconclusive_count: int
    total_http_requests: int
    total_llm_tokens: int
    total_wall_seconds: float
    stage_timings_ms: dict[str, float] = field(default_factory=dict)
    bundle_bytes_indexed: int = 0
    ledger: list[EndpointLedgerEntry] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_url": self.target_url,
            "ablation": self.ablation.to_dict(),
            "summary": {
                "total_endpoints": self.total_endpoints,
                "confirmed_inconsistent": self.confirmed_inconsistent,
                "verified_enforced": self.verified_enforced,
                "inconclusive_count": self.inconclusive_count,
                "total_http_requests": self.total_http_requests,
                "total_llm_tokens": self.total_llm_tokens,
                "total_wall_seconds": round(self.total_wall_seconds, 3),
                "bundle_bytes_indexed": self.bundle_bytes_indexed,
                "stage_timings_ms": {k: round(v, 2) for k, v in self.stage_timings_ms.items()},
            },
            "ledger": [item.to_dict() for item in self.ledger],
        }
