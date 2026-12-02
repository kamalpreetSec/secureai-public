"""Static MiniLM tokenizer configuration checks against a recorded consumer.
Never instantiate a tokenizer, import candidate code, deserialize tensors or infer.
A scoped PASS is not model admission or proof of native/runtime behavior.
"""
import argparse
import copy
import hashlib
import importlib.metadata
import itertools
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from assurance import loader_validation as base

PROFILE_ID = "minilm-tokenizer-st6.2.0-tf5.22.1-tok0.23.3-static-v1"
SUPPORTED = {"sentence-transformers": "6.2.0", "transformers": "5.22.1",
             "tokenizers": "0.23.3"}
EXTRA_SOURCES = {
    "packages/transformers/tokenization_utils_tokenizers.py",
    "packages/transformers/tokenization_utils_base.py",
    "packages/transformers/tokenization_python.py",
    "packages/transformers/models/bert/tokenization_bert.py",
    "packages/transformers/models/bert/__init__.py",
    "packages/transformers/models/auto/__init__.py",
    "packages/tokenizers/__init__.py",
}
FILES = {"tokenizer": "tokenizer.json", "tokenizer_config": "tokenizer_config.json",
         "special_tokens": "special_tokens_map.json", "vocabulary": "vocab.txt",
         "config": "config.json", "sentence_bert_config": "sentence_bert_config.json"}
JSON_DOCS = {"tokenizer": "tokenizer", "tokenizer_config": "wrapper",
             "special_tokens": "special_map", "config": "model_config",
             "sentence_bert_config": "sentence_config"}
ROLES = ("pad_token", "unk_token", "cls_token", "sep_token", "mask_token")
FLAGS = {"special": True, "single_word": False, "lstrip": False,
         "rstrip": False, "normalized": False}


def require(condition, message):
    if not condition:
        raise base.InvalidInput(message)


def validate_schema(value, schema, definition):
    from jsonschema import Draft202012Validator
    local = {"$schema": schema["$schema"], "$defs": schema["$defs"],
             "$ref": "#/$defs/" + definition}
    Draft202012Validator.check_schema(local)
    return [e.message[:300] for e in itertools.islice(
        Draft202012Validator(local).iter_errors(value), 5)]


def parse_vocabulary(raw, limits):
    require(len(raw) <= limits["max_json_bytes"], "Vocabulary byte limit exceeded")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise base.InvalidInput("Vocabulary is not UTF-8") from exc
    # Do not use splitlines(): Unicode separators inside a token are not line breaks.
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    lines = [line[:-1] if line.endswith("\r") else line for line in lines]
    require(0 < len(lines) <= 50000, "Vocabulary entry count outside supported bound")
    require(all(line and len(line) <= 1024 for line in lines), "Invalid vocabulary token")
    require(len(set(lines)) == len(lines), "Duplicate vocabulary token")
    return lines


def expected_postprocessor(special):
    def token(role, segment):
        return {"SpecialToken": {"id": special[role]["token"], "type_id": segment}}
    def sequence(name, segment):
        return {"Sequence": {"id": name, "type_id": segment}}
    cls, sep = special["cls_token"], special["sep_token"]
    return {
        "type": "TemplateProcessing",
        "single": [token("cls_token", 0), sequence("A", 0), token("sep_token", 0)],
        "pair": [token("cls_token", 0), sequence("A", 0), token("sep_token", 0),
                 sequence("B", 1), token("sep_token", 1)],
        "special_tokens": {
            x["token"]: {"id": x["token"], "ids": [x["id"]], "tokens": [x["token"]]}
            for x in (cls, sep)
        },
    }


def validate_documents(documents, contract, schema):
    """Pure semantic entry point; tests can isolate semantics from identity gates."""
    checks = []
    for key, definition in JSON_DOCS.items():
        errors = (["Required document absent"] if key not in documents else
                  validate_schema(documents[key], schema, definition))
        checks.append(base.check("schema_" + key, not errors,
                                 "Structure accepted" if not errors else "; ".join(errors)))
    if "vocabulary" not in documents:
        checks.append(base.check("vocabulary_document", False, "Required vocabulary absent"))
    if any(c["outcome"] != "PASS" for c in checks):
        return checks, {}
    t, wrapper, special_map = (documents[k] for k in
                               ("tokenizer", "tokenizer_config", "special_tokens"))
    cfg, sentence = documents["config"], documents["sentence_bert_config"]
    special = contract.get("special_tokens", {})
    valid_contract = (
        contract.get("runtime_profile_id") == PROFILE_ID
        and contract.get("tokenizer_class") == "BertTokenizer"
        and contract.get("algorithm") == "WordPiece"
        and type(contract.get("vocabulary_size")) is int
        and 0 < contract["vocabulary_size"] <= 50000
        and set(special) == set(ROLES)
        and all(isinstance(x, dict) and set(x) == {"token", "id"}
                and isinstance(x["token"], str) and type(x["id"]) is int
                and 0 <= x["id"] < contract["vocabulary_size"] for x in special.values())
        and len({x["id"] for x in special.values()}) == len(ROLES)
        and len({x["token"] for x in special.values()}) == len(ROLES)
    )
    checks.append(base.check("tokenizer_contract", valid_contract,
                             "Explicit supported class, algorithm, vocabulary and roles"))
    if not valid_contract:
        return checks, {}
    vocab, lines = t["model"]["vocab"], documents["vocabulary"]
    size = contract["vocabulary_size"]
    checks.append(base.check("vocabulary_size", len(vocab) == len(lines) == size,
                             "JSON and text vocabulary counts match the reviewed contract"))
    ids_ok = all(type(v) is int and 0 <= v < size for v in vocab.values())
    checks.append(base.check("vocabulary_ids", ids_ok and set(vocab.values()) == set(range(size)),
                             "Vocabulary IDs are unique, contiguous and in range"))
    checks.append(base.check("vocabulary_representations",
                             len(set(lines)) == len(lines) and len(lines) == len(vocab)
                             and all(vocab.get(token) == i for i, token in enumerate(lines)),
                             "Text line positions and JSON token mappings agree"))
    checks.append(base.check("special_token_vocabulary",
                             all(vocab.get(x["token"]) == x["id"] for x in special.values()),
                             "Special strings select their reviewed vocabulary IDs"))
    expected_map = {role: special[role]["token"] for role in ROLES}
    checks.append(base.check("special_token_roles", special_map == expected_map
                             and all(wrapper.get(k) == v for k, v in expected_map.items()),
                             "Wrapper and role map agree with reviewed special tokens"))
    added = t["added_tokens"]
    expected_added = [{"id": special[k]["id"], "content": special[k]["token"], **FLAGS}
                      for k in ROLES]
    added_ok = (len(added) == len(expected_added)
                and sorted(added, key=lambda x: x["id"]) ==
                sorted(expected_added, key=lambda x: x["id"]))
    checks.append(base.check("added_token_definitions", added_ok,
                             "Special-token metadata is consistent; repeated base IDs are intentional"))
    options = {k: v for k, v in t["model"].items() if k != "vocab"}
    checks.append(base.check("wordpiece_options",
                             options == {"type": contract["algorithm"], **contract["wordpiece_options"]}
                             and options["unk_token"] == special["unk_token"]["token"],
                             "WordPiece options and unknown-token selection are reviewed"))
    for key in ("normalizer", "pre_tokenizer", "decoder"):
        checks.append(base.check("processing_" + key, t[key] == contract[key],
                                 "Operation type and all settings match the reviewed contract"))
    checks.append(base.check("wrapper_configuration",
                             wrapper == {**contract["wrapper_settings"], **expected_map,
                                         "tokenizer_class": contract["tokenizer_class"]},
                             "Only the reviewed tokenizer wrapper/class settings are present"))
    normal = t["normalizer"]
    checks.append(base.check("normalizer_wrapper_consistency",
                             normal["lowercase"] is wrapper["do_lower_case"]
                             and normal["handle_chinese_chars"] is wrapper["tokenize_chinese_chars"]
                             and normal["strip_accents"] == wrapper["strip_accents"],
                             "Serialized and reconstructed BERT normalization settings agree"))
    checks.append(base.check("postprocessing_layout",
                             t["post_processor"] == expected_postprocessor(special),
                             "Single/pair sequences retain input, boundaries and expected segment IDs"))
    checks.append(base.check("saved_padding", t["padding"] == contract["saved_padding"]
                             and t["padding"]["pad_id"] == special["pad_token"]["id"]
                             and t["padding"]["pad_token"] == special["pad_token"]["token"],
                             "Saved padding settings and token identity agree"))
    checks.append(base.check("saved_truncation", t["truncation"] == contract["saved_truncation"],
                             "Saved truncation settings match the reviewed package"))
    checks.append(base.check("model_vocabulary_capacity",
                             cfg["model_type"] == "bert" and cfg["vocab_size"] == size
                             and cfg["pad_token_id"] == special["pad_token"]["id"]
                             and cfg["type_vocab_size"] == 2,
                             "IDs and segments fit the declared BERT configuration; weights not loaded"))
    lengths = contract["length_settings"]
    length_ok = (t["truncation"]["max_length"] == lengths["saved_truncation"]
                 and t["padding"]["strategy"]["Fixed"] == lengths["saved_padding"]
                 and wrapper["model_max_length"] == lengths["wrapper_maximum"]
                 and sentence["max_seq_length"] == lengths["application_maximum"]
                 and 2 <= sentence["max_seq_length"] <= cfg["max_position_embeddings"]
                 and sentence["do_lower_case"] is False)
    checks.append(base.check("length_configuration_precedence", length_ok,
                             "Reviewed construction override is 256 despite saved 128/wrapper 512"))
    effective = {
        "tokenizer_class": contract["tokenizer_class"], "algorithm": contract["algorithm"],
        "vocabulary_size": len(vocab), "special_tokens": special,
        "serialized_truncation": t["truncation"]["max_length"],
        "wrapper_declared_maximum": wrapper["model_max_length"],
        "st_construction_model_max_length": sentence["max_seq_length"],
        "expected_dense_text_call": {"truncation": "longest_first", "padding": "longest",
                                     "maximum_length": sentence["max_seq_length"]},
        "vocabulary_source": "reviewed BERT conversion extracts model.vocab from tokenizer.json",
        "vocab_txt_role": "upstream package consistency; not asserted necessary for deployed loading",
    }
    return checks, effective


def verify_runtime(profile, loader_profile, reference_root=None, installed=False):
    """Check the existing base profile plus additional tokenizer consumer bindings."""
    if reference_root is not None:
        reference_root = Path(reference_root)
    baseline = base.verify_runtime(
        loader_profile, None if installed else reference_root / "base", installed)
    checks = [base.check("module_runtime_binding", baseline["outcome"] == "PASS",
                         "Existing module consumer binding verified")]
    checks.append(base.check("supported_tokenizer_runtime",
                             profile.get("profile_id") == PROFILE_ID
                             and all(profile.get("packages", {}).get(k) == v
                                     for k, v in SUPPORTED.items())
                             and profile.get("packages") == loader_profile["packages"],
                             "Tokenizer rules match the recorded supported consumers"))
    entries = profile.get("source_files", [])
    names = [x["snapshot_path"] for x in entries]
    checks.append(base.check("tokenizer_source_inventory",
                             len(names) == len(set(names)) and set(names) == EXTRA_SOURCES,
                             "Additional consumer-source inventory is exact"))
    sources = []
    native = profile.get("native_component", {})
    checks.append(base.check("native_component_identity",
                             native.get("snapshot_path") == "native/tokenizers.abi3.so"
                             and native.get("installed_path") ==
                             "/opt/secureai/venv/lib64/python3.11/site-packages/tokenizers/tokenizers.abi3.so"
                             and type(native.get("size_bytes")) is int
                             and native["size_bytes"] > 0
                             and isinstance(native.get("sha256"), str)
                             and len(native["sha256"]) == 64
                             and all(c in "0123456789abcdef" for c in native["sha256"]),
                             "Recorded native identity is explicit; binary was not audited"))
    if not installed:
        receipt = base.load_json(reference_root / "tokenizer-manifest.json")
        checks.append(base.check("tokenizer_source_receipt",
                                 receipt.get("profile_id") == profile["profile_id"]
                                 and receipt.get("source_files") == entries
                                 and receipt.get("packages") == profile["packages"]
                                 and receipt.get("native_component") == native,
                                 "Offline receipt matches recorded profile and native observation"))
    for entry in entries:
        base.safe_path(entry["snapshot_path"])
        if installed:
            require(entry["snapshot_path"] in EXTRA_SOURCES, "Unreviewed runtime source")
            expected = Path("/opt/secureai/venv/lib64/python3.11/site-packages") / entry["snapshot_path"][9:]
            require(Path(entry["installed_path"]) == expected, "Unexpected installed source path")
            resolved = expected.resolve(strict=True)
            require(resolved.is_relative_to(Path("/opt/secureai/venv").resolve()), "Runtime source escaped")
            _, actual = base.read_file(resolved.parent, resolved.name, 4194304, False)
        else:
            _, actual = base.read_file(reference_root / "extra", entry["snapshot_path"], 4194304, False)
        okay = actual["sha256"] == entry["sha256"] and actual["size_bytes"] == entry["size_bytes"]
        sources.append({"path": entry["snapshot_path"], "matches": okay})
    checks.append(base.check("tokenizer_source_hashes", all(x["matches"] for x in sources),
                             "Additional consumer source bytes match the reviewed profile"))
    if installed and all(c["outcome"] == "PASS" for c in checks):
        resolved = Path(native["installed_path"]).resolve(strict=True)
        require(resolved.is_relative_to(Path("/opt/secureai/venv").resolve()), "Native component escaped")
        _, actual = base.read_file(resolved.parent, resolved.name, 33554432, False)
        checks.append(base.check("installed_native_identity", actual == {
            "size_bytes": native["size_bytes"], "sha256": native["sha256"]},
            "Installed native bytes match recorded identity; no native code executed"))
    return {"outcome": "PASS" if all(c["outcome"] == "PASS" for c in checks) else "FAIL",
            "mode": "installed-runtime" if installed else "offline-reference-source",
            "base_binding": {k: baseline[k] for k in ("outcome", "mode", "checks", "files")},
            "checks": checks, "files": sources}


def validate_model(root, model, schema, profile, progress=None):
    """Identity gates around four tokenizer files and cross-component configuration."""
    root = base.root_path(root)
    artifacts = model["artifacts"]
    paths = [x["path"] for x in artifacts]
    ids = [x["artifact_id"] for x in artifacts]
    require(len(paths) == len(set(paths)) and len(ids) == len(set(ids)), "Ambiguous catalogue")
    by_id = {x["artifact_id"]: x for x in artifacts}
    checks = []
    if progress is not None:
        progress["checks"] = checks
    checks += [base.check("consumer_selected_paths",
                         all(k in by_id and by_id[k]["path"] == v for k, v in FILES.items()),
                         "Catalogue paths are the actual reviewed consumer filenames")]
    inventory = base.scan_inventory(root)
    checks.append(base.check("package_inventory", inventory == set(paths),
                             "Exact declared package inventory"))
    if any(c["outcome"] != "PASS" for c in checks):
        return checks, {}, []
    documents, observations = {}, []
    if progress is not None:
        progress["artifact_observations"] = observations
    limits = profile["validation_limits"]
    for a in artifacts:
        retain = a["artifact_id"] in FILES
        bound = limits["max_json_bytes"] if retain else a["size_bytes"]
        raw, actual = base.read_file(root, a["path"], bound, retain)
        match = actual["sha256"] == a["sha256"] and actual["size_bytes"] == a["size_bytes"]
        observations.append({**actual, "artifact_id": a["artifact_id"],
                             "path": a["path"], "identity_matches": match})
        if a["artifact_id"] == "vocabulary":
            documents["vocabulary"] = parse_vocabulary(raw, limits)
        elif retain:
            documents[a["artifact_id"]] = base.parse_json(raw, limits)
    checks.append(base.check("artifact_identities",
                             all(x["identity_matches"] for x in observations),
                             "All model artifacts retain their reviewed hashes and sizes"))
    semantic, effective = validate_documents(documents, model["tokenizer_contract"], schema)
    checks.extend(semantic)
    capacity = model["runtime_contract"]["architecture_constraints"]["vocab_size"]
    settings = model["runtime_contract"]["loader_settings"]
    checks.append(base.check("module_contract_consistency",
                             model["tokenizer_contract"]["vocabulary_size"] == capacity
                             and settings["max_seq_length"] == documents["sentence_bert_config"]["max_seq_length"]
                             and model["runtime_contract"]["trust_remote_code"] is False
                             and model["runtime_contract"]["local_files_only_after_acquisition"] is True,
                             "Tokenizer and module contracts agree without enabling candidate code"))
    unchanged = base.scan_inventory(root) == inventory
    for a, previous in zip(artifacts, observations):
        _, actual = base.read_file(root, a["path"], previous["size_bytes"], False)
        unchanged = unchanged and actual["sha256"] == previous["sha256"] and actual["size_bytes"] == previous["size_bytes"]
    checks.append(base.check("package_unchanged", unchanged,
                             "Inventory and artifact bytes remained unchanged during validation"))
    return checks, effective, observations


def initial_report():
    return {"schema_version": "1.0", "scope": "minilm_tokenizer_static_configuration",
            "started_at": base.now(), "checks": [], "configuration_bindings": {},
            "limitations": [
                "Result applies only to the identified package and named static configuration checks.",
                "Consumer-call settings are derived from bound source; offline reference mode is not an installed-runtime verification.",
            ]}


def build_report(args, report=None):
    if report is None:
        report = initial_report()
    for name, path in (("tokenizer_runtime", args.runtime_profile), ("module_runtime", args.loader_profile),
                       ("inputs", args.inputs), ("schema", args.schema), ("validator", Path(__file__))):
        report["configuration_bindings"][name + "_sha256"] = base.digest(Path(path).read_bytes())
    profile = base.load_json(args.runtime_profile)
    loader_profile = base.load_json(args.loader_profile)
    require(report["configuration_bindings"]["module_runtime_sha256"] ==
            profile["base_loader_profile_sha256"], "Base runtime profile identity changed")
    runtime = verify_runtime(profile, loader_profile, args.reference_root, args.installed_runtime)
    report.update(runtime_profile_id=profile["profile_id"], runtime_profile_status=profile["status"],
                  runtime_binding=runtime)
    data, schema = base.load_json(args.inputs), base.load_json(args.schema)
    selected = [m for m in data["model_inputs"]["models"] if m["model_id"] == args.model_id]
    require(len(selected) == 1 and selected[0]["runtime_contract"]["runtime"] == "sentence-transformers",
            "Expected exactly one Sentence Transformers candidate")
    report.update(model_id=args.model_id, model_inputs_status=data["model_inputs"]["status"])
    if runtime["outcome"] != "PASS":
        report["outcome"] = "FAIL"
    else:
        checks, effective, observations = validate_model(args.model_root, selected[0], schema, profile, report)
        report.update(checks=checks, effective_configuration=effective,
                      artifact_observations=observations,
                      outcome="PASS" if all(x["outcome"] == "PASS" for x in checks) else "FAIL")
    report["finished_at"] = base.now()
    errors = validate_schema(report, schema, "report")
    require(not errors, "Generated report violates schema: " + "; ".join(errors))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-profile", "loader-profile", "inputs", "schema", "model-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--reference-root", type=Path)
    group.add_argument("--installed-runtime", action="store_true")
    parser.add_argument("--model-id", default="all-minilm-l6-v2-hf")
    args = parser.parse_args(argv)
    report = initial_report()
    try:
        report = build_report(args, report)
    except Exception as exc:
        report.update(outcome="ERROR", error_type=type(exc).__name__,
                      message=str(exc)[:1500], finished_at=base.now())
    sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=True) + "\n")
    return {"PASS": 0, "FAIL": 1, "ERROR": 2}[report["outcome"]]


if __name__ == "__main__":
    raise SystemExit(main())
