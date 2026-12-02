package main

import rego.v1

# Expected artifacts are loaded with --data; acceptance values live here.
# Input is pre-decision evidence from the trusted collector, not model JSON.
# DRAFT policy or model-input status intentionally cannot authorize intake.

policy_id := "secureai-model-intake-v1"
policy_status := "DRAFT"
allowed_model_licenses := {"Apache-2.0"}
allowed_weight_formats := {"gguf", "safetensors"}
modelaudit_blocking_severities := {"critical"}

required_checks := {
    "source_identity", "artifact_inventory", "digest_and_size_verification",
    "package_allowlist", "format_validation", "license_evidence",
    "loader_configuration", "modelaudit_security_scan", "clamav_malware_scan",
    "inspection_isolation", "toolchain_validation",
}

required_evidence := {
    "source_metadata", "license", "artifact_inventory", "format_validation",
    "modelaudit_report", "clamav_report", "toolchain_manifest",
    "inspection_profile", "rego_policy_bundle",
}

scanner_names := {"modelaudit", "clamav"}
modelaudit_severities := {"critical", "warning", "info", "debug"}

default allow := false

allow if count(deny) == 0

deny contains violation if {
    some violation in violations
}

nonempty_string(value) if {
    is_string(value)
    count(value) > 0
}

sha256(value) if {
    is_string(value)
    regex.match("^[0-9a-f]{64}$", value)
}

safe_path(path) if {
    nonempty_string(path)
    not startswith(path, "/")
    not contains(path, "\\")
    not contains(path, ":")
    not regex.match("[\\x00-\\x1f\\x7f]", path)
    every part in split(path, "/") {
        part != ""
        part != "."
        part != ".."
    }
}

valid_policy_configuration if {
    policy_status == "READY"
    nonempty_string(policy_id)
    is_set(allowed_model_licenses)
    count(allowed_model_licenses) > 0
    every license in allowed_model_licenses {
        nonempty_string(license)
    }
    is_set(allowed_weight_formats)
    count(allowed_weight_formats) > 0
    every format in allowed_weight_formats {
        format in {"gguf", "safetensors"}
    }
    is_set(modelaudit_blocking_severities)
    "critical" in modelaudit_blocking_severities
    every severity in modelaudit_blocking_severities {
        severity in modelaudit_severities
    }
}

valid_catalog if {
    data.model_inputs.schema_version == "1.0"
    data.model_inputs.status == "READY"
    is_array(data.model_inputs.models)
    count(data.model_inputs.models) > 0
    ids := {model.model_id | some model in data.model_inputs.models}
    count(ids) == count(data.model_inputs.models)
    every model in data.model_inputs.models {
        nonempty_string(model.model_id)
        nonempty_string(model.source.repository)
        model.source.kind in {"ollama", "huggingface"}
        is_array(model.artifacts)
        count(model.artifacts) > 0
        artifact_ids := {artifact.artifact_id | some artifact in model.artifacts}
        paths := {artifact.path | some artifact in model.artifacts}
        count(artifact_ids) == count(model.artifacts)
        count(paths) == count(model.artifacts)
        every artifact in model.artifacts {
            nonempty_string(artifact.artifact_id)
            nonempty_string(artifact.role)
            nonempty_string(artifact.expected_format)
            safe_path(artifact.path)
            sha256(artifact.sha256)
            is_number(artifact.size_bytes)
            artifact.size_bytes > 0
        }
    }
}

valid_input_shape if {
    is_object(input)
    input.schema_version == "1.0"
    input.report_type == "secureai-static-model-intake-evidence"
    input.execution_kind == "pipeline"
    not "decision" in object.keys(input)
    nonempty_string(input.model_id)
    is_object(input.source)
    is_object(input.configuration)
    is_object(input.license)
    is_object(input.inspection)
    is_array(input.artifacts)
    is_array(input.tools)
    is_array(input.checks)
    is_array(input.findings)
    is_array(input.evidence)
    is_array(input.limitations)
}

selected_model := model if {
    some model in data.model_inputs.models
    model.model_id == input.model_id
}

expected_artifacts := {artifact.artifact_id: artifact |
    some artifact in selected_model.artifacts
}

source_matches if {
    input.source.source_verification_outcome == "PASS"
    input.source.kind == selected_model.source.kind
    input.source.repository == selected_model.source.repository
    input.source.kind == "ollama"
    input.source.immutable_identity == sprintf("sha256:%s", [selected_model.source.immutable_manifest_sha256])
}

source_matches if {
    input.source.source_verification_outcome == "PASS"
    input.source.kind == selected_model.source.kind
    input.source.repository == selected_model.source.repository
    input.source.kind == "huggingface"
    input.source.immutable_identity == selected_model.source.immutable_revision
}

observed_artifact(id) if {
    some artifact in input.artifacts
    artifact.artifact_id == id
}

artifact_matches(actual, expected) if {
    actual.path == expected.path
    actual.role == expected.role
    actual.expected_sha256 == expected.sha256
    actual.observed_sha256 == expected.sha256
    actual.expected_size_bytes == expected.size_bytes
    actual.observed_size_bytes == expected.size_bytes
    actual.detected_format == expected.expected_format
    actual.identity_outcome == "PASS"
}

evidence_exists(id) if {
    some evidence in input.evidence
    evidence.evidence_id == id
}

valid_refs(refs) if {
    is_array(refs)
    count(refs) > 0
    every id in refs {
        evidence_exists(id)
    }
}

valid_evidence_records if {
    ids := {e.evidence_id | some e in input.evidence}
    paths := {e.path | some e in input.evidence}
    count(ids) == count(input.evidence)
    count(paths) == count(input.evidence)
    every e in input.evidence {
        nonempty_string(e.evidence_id)
        e.kind in required_evidence
        safe_path(e.path)
        sha256(e.sha256)
    }
}

evidence_kind_exists(kind) if {
    some e in input.evidence
    e.kind == kind
}

binding_exists(kind, digest) if {
    some e in input.evidence
    e.kind == kind
    e.sha256 == digest
}

valid_configuration_bindings if {
    sha256(input.configuration.inputs_sha256)
    sha256(input.configuration.report_schema_sha256)
    sha256(input.configuration.rego_bundle_sha256)
    sha256(input.configuration.toolchain_manifest_sha256)
    binding_exists("rego_policy_bundle", input.configuration.rego_bundle_sha256)
    binding_exists("toolchain_manifest", input.configuration.toolchain_manifest_sha256)
}

valid_check(check) if {
    check.check_id in required_checks
    check.outcome == "PASS"
    count(check.reason_codes) == 0
    valid_refs(check.evidence_ids)
}

check_exists(id) if {
    some check in input.checks
    check.check_id == id
}

valid_artifact_coverage(artifact) if {
    is_array(artifact.coverage)
    count(artifact.coverage) == count(scanner_names)
    names := {entry.tool | some entry in artifact.coverage}
    names == scanner_names
    every entry in artifact.coverage {
        entry.state == "complete"
        count(entry.reason_codes) == 0
        valid_refs(entry.evidence_ids)
    }
}

valid_scanner_record(tool) if {
    tool.tool in scanner_names
    nonempty_string(tool.version)
    tool.execution_state == "complete"
    tool.exit_code in {0, 1}
    tool.toolchain_sha256 == input.configuration.toolchain_manifest_sha256
    valid_refs(tool.evidence_ids)
}

scanner_exists(name) if {
    some tool in input.tools
    tool.tool == name
}

valid_clamav_database(tool) if {
    nonempty_string(tool.signature_database.database_version)
    tool.signature_database.freshness_outcome == "PASS"
    sha256(tool.signature_database.database_manifest_sha256)
    timestamp := time.parse_rfc3339_ns(tool.signature_database.database_timestamp)
    timestamp <= time.parse_rfc3339_ns(input.finished_at)
}

known_modelaudit_severity(finding) if {
    is_string(finding.severity)
    lower(finding.severity) in modelaudit_severities
}

valid_finding(finding) if {
    finding.tool in scanner_names
    nonempty_string(finding.finding_id)
    is_boolean(finding.malware_detected)
    is_array(finding.artifact_ids)
    every id in finding.artifact_ids {
        observed_artifact(id)
    }
    valid_refs(finding.evidence_ids)
}

valid_inspection if {
    input.inspection.isolation_outcome == "PASS"
    input.inspection.inference_performed == false
    input.inspection.unpickling_performed == false
    input.inspection.remote_model_code_executed == false
    input.inspection.network_enabled_during_inspection == false
    input.inspection.sensitive_credentials_present == false
    input.inspection.resource_limits_verified == true
    input.inspection.read_only_inputs_verified == true
    valid_refs(input.inspection.evidence_ids)
}

valid_license if {
    input.license.decision == "PASS"
    input.license.declared_spdx == selected_model.expected_license
    input.license.declared_spdx in allowed_model_licenses
    valid_refs(input.license.evidence_ids)
}

ordered_timestamps if {
    start := time.parse_rfc3339_ns(input.started_at)
    end := time.parse_rfc3339_ns(input.finished_at)
    end >= start
}

violations contains {"msg": "Policy configuration must be valid and READY", "code": "policy_not_ready"} if not valid_policy_configuration

violations contains {"msg": "Model inputs must be valid and READY", "code": "model_inputs_not_ready"} if not valid_catalog

violations contains {"msg": "Expected pipeline pre-decision evidence with required containers", "code": "invalid_evidence_document"} if not valid_input_shape

violations contains {"msg": "Model is not in the trusted input catalogue", "code": "unknown_model"} if not selected_model

violations contains {"msg": "Source or immutable identity does not match the model input", "code": "source_mismatch"} if not source_matches

violations contains {"msg": "Configured weight format is not allowed", "code": "weight_format_denied"} if {
    selected_model
    not selected_model.expected_weight_format in allowed_weight_formats
}

violations contains {"msg": "A required artifact is missing", "code": "missing_artifact", "artifact_id": expected.artifact_id} if {
    some expected in selected_model.artifacts
    not observed_artifact(expected.artifact_id)
}

violations contains {"msg": "An unlisted artifact was supplied", "code": "unlisted_artifact", "artifact_id": actual.artifact_id} if {
    some actual in input.artifacts
    not expected_artifacts[actual.artifact_id]
}

violations contains {"msg": "Artifact identity, size, path, role or format differs", "code": "artifact_mismatch", "artifact_id": actual.artifact_id} if {
    some actual in input.artifacts
    expected := expected_artifacts[actual.artifact_id]
    not artifact_matches(actual, expected)
}

violations contains {"msg": "Duplicate artifact IDs are not allowed", "code": "duplicate_artifact"} if {
    ids := {a.artifact_id | some a in input.artifacts}
    count(input.artifacts) != count(ids)
}

violations contains {"msg": "Duplicate artifact paths are not allowed", "code": "duplicate_artifact_path"} if {
    paths := {a.path | some a in input.artifacts}
    count(input.artifacts) != count(paths)
}

violations contains {"msg": "Every artifact requires complete coverage from both scanners", "code": "incomplete_coverage", "artifact_id": artifact.artifact_id} if {
    some artifact in input.artifacts
    not valid_artifact_coverage(artifact)
}

violations contains {"msg": "Evidence IDs/paths must be unique, safe and digest-bound", "code": "invalid_evidence_records"} if not valid_evidence_records

violations contains {"msg": "A required evidence category is missing", "code": "missing_evidence", "kind": kind} if {
    some kind in required_evidence
    not evidence_kind_exists(kind)
}

violations contains {"msg": "Configuration, Rego or toolchain bindings are missing/inconsistent", "code": "invalid_configuration_bindings"} if not valid_configuration_bindings

violations contains {"msg": "A required check is missing", "code": "missing_check", "check_id": id} if {
    some id in required_checks
    not check_exists(id)
}

violations contains {"msg": "A mandatory check did not pass or lacks evidence", "code": "check_failed", "check_id": check.check_id} if {
    some check in input.checks
    not valid_check(check)
}

violations contains {"msg": "Duplicate checks are not allowed", "code": "duplicate_check"} if {
    ids := {check.check_id | some check in input.checks}
    count(ids) != count(input.checks)
}

violations contains {"msg": "A required scanner result is missing", "code": "missing_scanner", "tool": name} if {
    some name in scanner_names
    not scanner_exists(name)
}

violations contains {"msg": "Scanner failed, is incomplete or has invalid evidence", "code": "invalid_scanner_result", "tool": tool.tool} if {
    some tool in input.tools
    not valid_scanner_record(tool)
}

violations contains {"msg": "Duplicate scanner records are not allowed", "code": "duplicate_scanner"} if {
    names := {tool.tool | some tool in input.tools}
    count(names) != count(input.tools)
}

violations contains {"msg": "ClamAV reports malware", "code": "malware_detected"} if {
    some tool in input.tools
    tool.tool == "clamav"
    tool.exit_code == 1
}

violations contains {"msg": "ClamAV database identity/freshness is missing or failed", "code": "invalid_signature_database"} if {
    some tool in input.tools
    tool.tool == "clamav"
    not valid_clamav_database(tool)
}

violations contains {"msg": "Finding metadata or evidence references are invalid", "code": "invalid_finding"} if {
    some finding in input.findings
    not valid_finding(finding)
}

violations contains {"msg": "Duplicate finding IDs are not allowed", "code": "duplicate_finding"} if {
    ids := {finding.finding_id | some finding in input.findings}
    count(ids) != count(input.findings)
}

violations contains {"msg": "Malware detection blocks intake independently of severity", "code": "malware_detected"} if {
    some finding in input.findings
    finding.malware_detected == true
}

violations contains {"msg": "ModelAudit returned an unknown severity", "code": "unknown_modelaudit_severity"} if {
    some finding in input.findings
    finding.tool == "modelaudit"
    not known_modelaudit_severity(finding)
}

violations contains {"msg": "ModelAudit finding meets the configured blocking severity", "code": "modelaudit_blocking_finding", "finding_id": finding.finding_id} if {
    some finding in input.findings
    finding.tool == "modelaudit"
    lower(finding.severity) in modelaudit_blocking_severities
}

violations contains {"msg": "ClamAV findings do not use a severity scale", "code": "invalid_clamav_severity"} if {
    some finding in input.findings
    finding.tool == "clamav"
    object.get(finding, "severity", "missing") != null
}

violations contains {"msg": "License evidence does not satisfy the selected model and policy", "code": "license_denied"} if not valid_license

violations contains {"msg": "Static inspection isolation was not established", "code": "inspection_not_verified"} if not valid_inspection

violations contains {"msg": "Evidence timestamps are invalid or reversed", "code": "invalid_timestamps"} if not ordered_timestamps
