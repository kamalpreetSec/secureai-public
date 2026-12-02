package main

import rego.v1

# ALL VALUES IN THIS FILE ARE SYNTHETIC UNIT-TEST DATA.
# No scanner, model, database, network call or release is exercised here.
# READY is a test override only; actual policy and candidate remain DRAFT.

fixture_digest := "1111111111111111111111111111111111111111111111111111111111111111"
fixture_catalog := object.union(data.model_inputs, {"status": "READY"})
fixture_model := data.model_inputs.models[0]

fixture_source_identity := sprintf("sha256:%s", [fixture_model.source.immutable_manifest_sha256])

fixture_evidence := [{
    "evidence_id": kind,
    "kind": kind,
    "path": sprintf("synthetic/%s.json", [kind]),
    "sha256": fixture_digest,
    "description": "Synthetic unit-test evidence; no actual scan",
} | some kind in required_evidence]

fixture_artifacts := [{
    "artifact_id": artifact.artifact_id,
    "path": artifact.path,
    "role": artifact.role,
    "expected_sha256": artifact.sha256,
    "observed_sha256": artifact.sha256,
    "expected_size_bytes": artifact.size_bytes,
    "observed_size_bytes": artifact.size_bytes,
    "identity_outcome": "PASS",
    "detected_format": artifact.expected_format,
    "coverage": [{
        "tool": name,
        "state": "complete",
        "evidence_ids": [sprintf("%s_report", [name])],
        "reason_codes": [],
    } | some name in scanner_names],
} | some artifact in fixture_model.artifacts]

fixture_tools := [{
    "tool": name,
    "version": "synthetic-not-an-installed-version",
    "execution_state": "complete",
    "exit_code": 0,
    "toolchain_sha256": fixture_digest,
    "evidence_ids": [sprintf("%s_report", [name])],
    "signature_database": {
        "database_version": "synthetic-database",
        "database_timestamp": "2026-11-19T00:00:00Z",
        "freshness_outcome": "PASS",
        "database_manifest_sha256": fixture_digest,
    },
} | some name in scanner_names]

fixture_checks := [{
    "check_id": id,
    "outcome": "PASS",
    "evidence_ids": ["artifact_inventory"],
    "reason_codes": [],
    "summary": "Synthetic prerequisite check",
} | some id in required_checks]

fixture_input := {
    "schema_version": "1.0",
    "report_type": "secureai-static-model-intake-evidence",
    "execution_kind": "pipeline",
    "run_id": "synthetic-unit-test-not-a-real-intake-run",
    "source_commit": "58635835670b1b34943f5db4ce4a40f5e67b079a",
    "started_at": "2026-11-19T00:00:00Z",
    "finished_at": "2026-11-19T00:01:00Z",
    "model_id": fixture_model.model_id,
    "source": {
        "kind": fixture_model.source.kind,
        "repository": fixture_model.source.repository,
        "immutable_identity": fixture_source_identity,
        "source_verification_outcome": "PASS",
    },
    "configuration": {
        "inputs_sha256": fixture_digest,
        "report_schema_sha256": fixture_digest,
        "rego_bundle_sha256": fixture_digest,
        "toolchain_manifest_sha256": fixture_digest,
    },
    "artifacts": fixture_artifacts,
    "license": {"declared_spdx": "Apache-2.0", "decision": "PASS", "evidence_ids": ["license"]},
    "tools": fixture_tools,
    "checks": fixture_checks,
    "findings": [],
    "inspection": {
        "isolation_outcome": "PASS",
        "inference_performed": false,
        "unpickling_performed": false,
        "remote_model_code_executed": false,
        "network_enabled_during_inspection": false,
        "sensitive_credentials_present": false,
        "resource_limits_verified": true,
        "read_only_inputs_verified": true,
        "evidence_ids": ["inspection_profile"],
    },
    "evidence": fixture_evidence,
    "limitations": ["Synthetic fixture only; no real files, scans or candidate approval"],
}

fixture_finding(severity) := {
    "finding_id": "synthetic-finding",
    "tool": "modelaudit",
    "artifact_ids": ["weights"],
    "severity": severity,
    "rule_id": "synthetic-rule",
    "malware_detected": false,
    "summary": "Synthetic finding",
    "evidence_ids": ["modelaudit_report"],
}

permits(document) if {
    allow with input as document
        with data.model_inputs as fixture_catalog
        with data.main.policy_status as "READY"
}

denies(code, document) if {
    results := deny with input as document
        with data.model_inputs as fixture_catalog
        with data.main.policy_status as "READY"
    some result in results
    result.code == code
}

# Unit tests are executed later with the pinned Conftest/OPA toolchain.

test_valid_evidence_allowed if permits(fixture_input)

test_current_draft_data_denied if {
    results := deny with input as fixture_input
    some result in results
    result.code == "policy_not_ready"
}

test_draft_catalog_denied if {
    catalogue := object.union(fixture_catalog, {"status": "DRAFT"})
    results := deny with input as fixture_input
        with data.model_inputs as catalogue
        with data.main.policy_status as "READY"
    some result in results
    result.code == "model_inputs_not_ready"
}

test_empty_input_denied if denies("invalid_evidence_document", {})

test_synthetic_report_cannot_authorize if {
    denies("invalid_evidence_document", object.union(fixture_input, {"execution_kind": "synthetic_validation"}))
}

test_final_decision_is_not_an_input_premise if {
    denies("invalid_evidence_document", object.union(fixture_input, {"decision": {"outcome": "PASS"}}))
}

test_unknown_model_denied if {
    denies("unknown_model", object.union(fixture_input, {"model_id": "unapproved-model"}))
}

test_source_mismatch_denied if {
    source := object.union(fixture_input.source, {"repository": "unapproved/repository"})
    denies("source_mismatch", object.union(fixture_input, {"source": source}))
}

test_revision_mismatch_denied if {
    source := object.union(fixture_input.source, {"immutable_identity": "sha256:unapproved"})
    denies("source_mismatch", object.union(fixture_input, {"source": source}))
}

test_missing_artifact_denied if {
    artifacts := [a | some a in fixture_input.artifacts; a.artifact_id != "weights"]
    denies("missing_artifact", object.union(fixture_input, {"artifacts": artifacts}))
}

test_extra_artifact_denied if {
    extra := object.union(fixture_input.artifacts[0], {"artifact_id": "unapproved-script", "path": "unapproved.py"})
    denies("unlisted_artifact", object.union(fixture_input, {"artifacts": array.concat(fixture_input.artifacts, [extra])}))
}

test_digest_mismatch_denied if {
    artifact := object.union(fixture_input.artifacts[0], {"observed_sha256": fixture_digest})
    artifacts := array.concat([artifact], array.slice(fixture_input.artifacts, 1, count(fixture_input.artifacts)))
    denies("artifact_mismatch", object.union(fixture_input, {"artifacts": artifacts}))
}

test_forged_expected_digest_denied if {
    artifact := object.union(fixture_input.artifacts[0], {"expected_sha256": fixture_digest, "observed_sha256": fixture_digest})
    artifacts := array.concat([artifact], array.slice(fixture_input.artifacts, 1, count(fixture_input.artifacts)))
    denies("artifact_mismatch", object.union(fixture_input, {"artifacts": artifacts}))
}

test_size_mismatch_denied if {
    artifact := object.union(fixture_input.artifacts[0], {"observed_size_bytes": 0})
    artifacts := array.concat([artifact], array.slice(fixture_input.artifacts, 1, count(fixture_input.artifacts)))
    denies("artifact_mismatch", object.union(fixture_input, {"artifacts": artifacts}))
}

test_path_mismatch_denied if {
    artifact := object.union(fixture_input.artifacts[0], {"path": "../escape"})
    artifacts := array.concat([artifact], array.slice(fixture_input.artifacts, 1, count(fixture_input.artifacts)))
    denies("artifact_mismatch", object.union(fixture_input, {"artifacts": artifacts}))
}

test_format_mismatch_denied if {
    artifact := object.union(fixture_input.artifacts[0], {"detected_format": "pickle"})
    artifacts := array.concat([artifact], array.slice(fixture_input.artifacts, 1, count(fixture_input.artifacts)))
    denies("artifact_mismatch", object.union(fixture_input, {"artifacts": artifacts}))
}

test_duplicate_artifact_denied if {
    artifacts := array.concat(fixture_input.artifacts, [fixture_input.artifacts[0]])
    denies("duplicate_artifact", object.union(fixture_input, {"artifacts": artifacts}))
}

test_incomplete_artifact_coverage_denied if {
    artifact := object.union(fixture_input.artifacts[0], {"coverage": []})
    artifacts := array.concat([artifact], array.slice(fixture_input.artifacts, 1, count(fixture_input.artifacts)))
    denies("incomplete_coverage", object.union(fixture_input, {"artifacts": artifacts}))
}

test_missing_check_denied if {
    checks := [c | some c in fixture_input.checks; c.check_id != "format_validation"]
    denies("missing_check", object.union(fixture_input, {"checks": checks}))
}

test_failed_check_denied if {
    checks := [object.union(c, {"outcome": "FAIL"}) | some c in fixture_input.checks]
    denies("check_failed", object.union(fixture_input, {"checks": checks}))
}

test_duplicate_check_denied if {
    checks := array.concat(fixture_input.checks, [fixture_input.checks[0]])
    denies("duplicate_check", object.union(fixture_input, {"checks": checks}))
}

test_missing_evidence_denied if {
    evidence := [e | some e in fixture_input.evidence; e.kind != "license"]
    denies("missing_evidence", object.union(fixture_input, {"evidence": evidence}))
}

test_duplicate_evidence_denied if {
    evidence := array.concat(fixture_input.evidence, [fixture_input.evidence[0]])
    denies("invalid_evidence_records", object.union(fixture_input, {"evidence": evidence}))
}

test_dangling_reference_denied if {
    checks := [object.union(c, {"evidence_ids": ["nonexistent"]}) | some c in fixture_input.checks]
    denies("check_failed", object.union(fixture_input, {"checks": checks}))
}

test_missing_scanner_denied if {
    tools := [t | some t in fixture_input.tools; t.tool != "clamav"]
    denies("missing_scanner", object.union(fixture_input, {"tools": tools}))
}

test_scanner_error_denied if {
    tools := [object.union(t, {"exit_code": 2}) | some t in fixture_input.tools]
    denies("invalid_scanner_result", object.union(fixture_input, {"tools": tools}))
}

test_incomplete_scanner_denied if {
    tools := [object.union(t, {"execution_state": "partial"}) | some t in fixture_input.tools]
    denies("invalid_scanner_result", object.union(fixture_input, {"tools": tools}))
}

test_clamav_malware_exit_denied if {
    tools := [object.union(t, {"exit_code": 1}) | some t in fixture_input.tools]
    denies("malware_detected", object.union(fixture_input, {"tools": tools}))
}

test_clamav_database_missing_denied if {
    tools := [object.union(t, {"signature_database": null}) | some t in fixture_input.tools]
    denies("invalid_signature_database", object.union(fixture_input, {"tools": tools}))
}

test_critical_denied if {
    denies("modelaudit_blocking_finding", object.union(fixture_input, {"findings": [fixture_finding("critical")]}))
}

test_uppercase_critical_denied if {
    denies("modelaudit_blocking_finding", object.union(fixture_input, {"findings": [fixture_finding("CRITICAL")]}))
}

test_warning_info_debug_do_not_block_by_severity if {
    every severity in ["warning", "INFO", "debug"] {
        permits(object.union(fixture_input, {"findings": [fixture_finding(severity)]}))
    }
}

test_unknown_modelaudit_severity_denied if {
    denies("unknown_modelaudit_severity", object.union(fixture_input, {"findings": [fixture_finding("medium")]}))
}

test_missing_modelaudit_severity_denied if {
    denies("unknown_modelaudit_severity", object.union(fixture_input, {"findings": [fixture_finding(null)]}))
}

test_malware_flag_overrides_nonblocking_severity if {
    finding := object.union(fixture_finding("info"), {"malware_detected": true})
    denies("malware_detected", object.union(fixture_input, {"findings": [finding]}))
}

test_duplicate_finding_denied if {
    finding := fixture_finding("info")
    denies("duplicate_finding", object.union(fixture_input, {"findings": [finding, finding]}))
}

test_unapproved_license_denied if {
    license := object.union(fixture_input.license, {"declared_spdx": "UNAPPROVED"})
    denies("license_denied", object.union(fixture_input, {"license": license}))
}

test_missing_license_evidence_denied if {
    license := object.union(fixture_input.license, {"evidence_ids": []})
    denies("license_denied", object.union(fixture_input, {"license": license}))
}

test_inspection_violations_denied if {
    every field in ["inference_performed", "unpickling_performed", "remote_model_code_executed", "network_enabled_during_inspection", "sensitive_credentials_present"] {
        inspection := object.union(fixture_input.inspection, {field: true})
        denies("inspection_not_verified", object.union(fixture_input, {"inspection": inspection}))
    }
}

test_missing_isolation_controls_denied if {
    every field in ["resource_limits_verified", "read_only_inputs_verified"] {
        inspection := object.union(fixture_input.inspection, {field: false})
        denies("inspection_not_verified", object.union(fixture_input, {"inspection": inspection}))
    }
}

test_reversed_timestamps_denied if {
    denies("invalid_timestamps", object.union(fixture_input, {"finished_at": "2026-11-18T23:59:00Z"}))
}

test_missing_rego_binding_denied if {
    configuration := object.union(fixture_input.configuration, {"rego_bundle_sha256": null})
    denies("invalid_configuration_bindings", object.union(fixture_input, {"configuration": configuration}))
}


test_minilm_evidence_allowed if {
    model := data.model_inputs.models[1]
    artifacts := [{
        "artifact_id": a.artifact_id,
        "path": a.path,
        "role": a.role,
        "expected_sha256": a.sha256,
        "observed_sha256": a.sha256,
        "expected_size_bytes": a.size_bytes,
        "observed_size_bytes": a.size_bytes,
        "identity_outcome": "PASS",
        "detected_format": a.expected_format,
        "coverage": fixture_artifacts[0].coverage,
    } | some a in model.artifacts]
    source := {
        "kind": "huggingface",
        "repository": model.source.repository,
        "immutable_identity": model.source.immutable_revision,
        "source_verification_outcome": "PASS",
    }
    document := object.union(fixture_input, {"model_id": model.model_id, "source": source, "artifacts": artifacts})
    permits(document)
}

test_clamav_uses_malware_outcomes_without_severity if {
    finding := object.union(fixture_finding(null), {"tool": "clamav", "evidence_ids": ["clamav_report"]})
    permits(object.union(fixture_input, {"findings": [finding]}))
}

test_invented_clamav_severity_denied if {
    finding := object.union(fixture_finding("critical"), {"tool": "clamav", "evidence_ids": ["clamav_report"]})
    denies("invalid_clamav_severity", object.union(fixture_input, {"findings": [finding]}))
}
