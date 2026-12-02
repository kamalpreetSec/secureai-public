"""Functional tokenizer-contract fixtures; never load a tokenizer or model."""
import argparse
import copy
import contextlib
import io
from unittest import mock
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from assurance import tokenizer_validation as v

spec = importlib.util.spec_from_file_location("module_fixtures", ROOT / "tests/test_loader_validation.py")
module_fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module_fixtures)


class Fixture(unittest.TestCase):
    def setUp(self):
        data = v.base.load_json(ROOT / "config/model-inputs.json")
        self.model = copy.deepcopy(next(m for m in data["model_inputs"]["models"]
                                      if m["model_id"] == "all-minilm-l6-v2-hf"))
        self.contract = self.model["tokenizer_contract"]
        self.contract["vocabulary_size"] = 7
        for role, i in zip(v.ROLES, range(5)):
            self.contract["special_tokens"][role]["id"] = i
        self.schema = v.base.load_json(ROOT / "config/model-tokenizer.schema.json")
        self.profile = v.base.load_json(ROOT / "config/model-tokenizer-runtime.json")
        vocab = {"[PAD]": 0, "[UNK]": 1, "[CLS]": 2, "[SEP]": 3, "[MASK]": 4,
                 "cats": 5, "sleep": 6}
        post = {
            "type": "TemplateProcessing",
            "single": [{"SpecialToken": {"id": "[CLS]", "type_id": 0}},
                       {"Sequence": {"id": "A", "type_id": 0}},
                       {"SpecialToken": {"id": "[SEP]", "type_id": 0}}],
            "pair": [{"SpecialToken": {"id": "[CLS]", "type_id": 0}},
                     {"Sequence": {"id": "A", "type_id": 0}},
                     {"SpecialToken": {"id": "[SEP]", "type_id": 0}},
                     {"Sequence": {"id": "B", "type_id": 1}},
                     {"SpecialToken": {"id": "[SEP]", "type_id": 1}}],
            "special_tokens": {
                "[CLS]": {"id": "[CLS]", "ids": [2], "tokens": ["[CLS]"]},
                "[SEP]": {"id": "[SEP]", "ids": [3], "tokens": ["[SEP]"]}}}
        self.docs = {
            "tokenizer": {
                "version": "1.0", "truncation": copy.deepcopy(self.contract["saved_truncation"]),
                "padding": copy.deepcopy(self.contract["saved_padding"]),
                "added_tokens": [{"id": i, "content": t, "special": True, "single_word": False,
                                  "lstrip": False, "rstrip": False, "normalized": False}
                                 for t, i in list(vocab.items())[:5]],
                "normalizer": copy.deepcopy(self.contract["normalizer"]),
                "pre_tokenizer": copy.deepcopy(self.contract["pre_tokenizer"]),
                "post_processor": post, "decoder": copy.deepcopy(self.contract["decoder"]),
                "model": {"type": "WordPiece", **self.contract["wordpiece_options"], "vocab": vocab}},
            "tokenizer_config": {**self.contract["wrapper_settings"], "tokenizer_class": "BertTokenizer",
                                 **{k: x["token"] for k, x in self.contract["special_tokens"].items()}},
            "special_tokens": {k: x["token"] for k, x in self.contract["special_tokens"].items()},
            "vocabulary": list(vocab),
            "config": copy.deepcopy(module_fixtures.REAL_DOCUMENTS["config"]),
            "sentence_bert_config": {"max_seq_length": 256, "do_lower_case": False}}
        self.docs["config"]["vocab_size"] = 7
        self.model["runtime_contract"]["architecture_constraints"]["vocab_size"] = 7

    def result(self):
        return v.validate_documents(self.docs, self.contract, self.schema)

    def rejected(self, expected=None):
        checks, _ = self.result()
        failed = [c["check_id"] for c in checks if c["outcome"] != "PASS"]
        self.assertTrue(failed, checks)
        if expected:
            self.assertIn(expected, failed)

    def package(self, root):
        payload = {}
        for identity, name in v.FILES.items():
            if identity == "vocabulary":
                payload[identity] = ("\n".join(self.docs[identity]) + "\n").encode()
            else:
                payload[identity] = (json.dumps(self.docs[identity]) + "\n").encode()
        payload.update(weights=b"synthetic weight bytes - not a model",
                       modules=json.dumps(module_fixtures.REAL_DOCUMENTS["modules"]).encode(),
                       pooling_config=json.dumps(module_fixtures.REAL_DOCUMENTS["pooling_config"]).encode(),
                       sentence_transformers_config=json.dumps(
                           module_fixtures.REAL_DOCUMENTS["sentence_transformers_config"]).encode(),
                       model_card=b"Synthetic test model card")
        for a in self.model["artifacts"]:
            b = payload[a["artifact_id"]]
            p = root / a["path"]
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b)
            a.update(size_bytes=len(b), sha256=v.base.digest(b))


class SemanticTests(Fixture):
    def test_valid_synthetic_configuration(self):
        checks, effective = self.result()
        self.assertTrue(all(c["outcome"] == "PASS" for c in checks), checks)
        self.assertEqual(effective["st_construction_model_max_length"], 256)

    def test_saved_128_wrapper_512_application_256_are_distinct(self):
        checks, effective = self.result()
        self.assertTrue(all(c["outcome"] == "PASS" for c in checks))
        self.assertEqual((effective["serialized_truncation"], effective["wrapper_declared_maximum"],
                          effective["st_construction_model_max_length"]), (128, 512, 256))

    def test_special_base_and_added_token_same_id_is_valid(self):
        self.assertEqual(self.docs["tokenizer"]["added_tokens"][0]["id"],
                         self.docs["tokenizer"]["model"]["vocab"]["[PAD]"])
        self.assertTrue(all(c["outcome"] == "PASS" for c in self.result()[0]))

    def test_tokenizer_key_order_is_not_semantic(self):
        t = self.docs["tokenizer"]
        self.docs["tokenizer"] = dict(reversed(list(t.items())))
        self.assertTrue(all(c["outcome"] == "PASS" for c in self.result()[0]))

    def test_vocab_id_swap_rejected(self):
        x = self.docs["tokenizer"]["model"]["vocab"]
        x["cats"], x["sleep"] = x["sleep"], x["cats"]
        self.rejected("vocabulary_representations")

    def test_duplicate_vocab_id_rejected(self):
        self.docs["tokenizer"]["model"]["vocab"]["cats"] = 6
        self.rejected("vocabulary_ids")

    def test_out_of_range_id_rejected(self):
        self.docs["tokenizer"]["model"]["vocab"]["cats"] = 7
        self.rejected("vocabulary_ids")

    def test_boolean_is_not_token_id(self):
        self.docs["tokenizer"]["model"]["vocab"]["cats"] = True
        self.rejected("schema_tokenizer")

    def test_duplicate_vocab_line_rejected(self):
        self.docs["vocabulary"][-1] = "cats"
        self.rejected("vocabulary_representations")

    def test_wrong_padding_id_rejected(self):
        self.docs["tokenizer"]["padding"]["pad_id"] = 5
        self.rejected("saved_padding")

    def test_wrong_padding_string_rejected(self):
        self.docs["tokenizer"]["padding"]["pad_token"] = "cats"
        self.rejected("saved_padding")

    def test_special_map_conflict_rejected(self):
        self.docs["special_tokens"]["pad_token"] = "cats"
        self.rejected("special_token_roles")

    def test_added_token_id_conflict_rejected(self):
        self.docs["tokenizer"]["added_tokens"][0]["id"] = 5
        self.rejected("added_token_definitions")

    def test_added_token_behavior_change_rejected(self):
        self.docs["tokenizer"]["added_tokens"][0]["normalized"] = True
        self.rejected("added_token_definitions")

    def test_extra_added_token_rejected(self):
        x = copy.deepcopy(self.docs["tokenizer"]["added_tokens"][0])
        x.update(id=5, content="cats")
        self.docs["tokenizer"]["added_tokens"].append(x)
        self.rejected("added_token_definitions")

    def test_unreviewed_normalizer_rejected(self):
        self.docs["tokenizer"]["normalizer"]["type"] = "UnexpectedNormalizer"
        self.rejected("processing_normalizer")

    def test_known_normalizer_changed_setting_rejected(self):
        self.docs["tokenizer"]["normalizer"]["lowercase"] = False
        self.rejected("processing_normalizer")

    def test_unknown_normalizer_argument_rejected(self):
        self.docs["tokenizer"]["normalizer"]["replacement"] = "arbitrary"
        self.rejected("schema_tokenizer")

    def test_wrapper_normalizer_disagreement_rejected(self):
        self.docs["tokenizer_config"]["do_lower_case"] = False
        self.rejected("normalizer_wrapper_consistency")

    def test_custom_class_rejected_without_import(self):
        self.docs["tokenizer_config"]["tokenizer_class"] = "do_not_import.Custom"
        self.rejected("wrapper_configuration")
        self.assertNotIn("do_not_import", sys.modules)

    def test_auto_map_rejected(self):
        self.docs["tokenizer_config"]["auto_map"] = {"AutoTokenizer": "custom.Tokenizer"}
        self.rejected("schema_tokenizer_config")

    def test_processor_selection_override_rejected(self):
        self.docs["tokenizer_config"]["processor_class"] = "UnexpectedProcessor"
        self.rejected("schema_tokenizer_config")

    def test_model_config_custom_code_map_rejected(self):
        self.docs["config"]["auto_map"] = {"AutoModel": "custom.Model"}
        self.rejected("schema_config")

    def test_wordpiece_prefix_change_rejected(self):
        self.docs["tokenizer"]["model"]["continuing_subword_prefix"] = "@@"
        self.rejected("wordpiece_options")

    def test_wordpiece_word_character_limit_change_rejected(self):
        self.docs["tokenizer"]["model"]["max_input_chars_per_word"] = 500
        self.rejected("wordpiece_options")

    def test_pre_tokenizer_change_rejected(self):
        self.docs["tokenizer"]["pre_tokenizer"]["type"] = "Whitespace"
        self.rejected("processing_pre_tokenizer")

    def test_decoder_change_rejected(self):
        self.docs["tokenizer"]["decoder"]["cleanup"] = False
        self.rejected("processing_decoder")

    def test_postprocessor_missing_input_rejected(self):
        self.docs["tokenizer"]["post_processor"]["single"].pop(1)
        self.rejected("postprocessing_layout")

    def test_postprocessor_wrong_special_id_rejected(self):
        self.docs["tokenizer"]["post_processor"]["special_tokens"]["[CLS]"]["ids"] = [5]
        self.rejected("postprocessing_layout")

    def test_pair_segment_change_rejected(self):
        self.docs["tokenizer"]["post_processor"]["pair"][3]["Sequence"]["type_id"] = 0
        self.rejected("postprocessing_layout")

    def test_model_declared_vocab_capacity_mismatch(self):
        self.docs["config"]["vocab_size"] = 6
        self.rejected("model_vocabulary_capacity")

    def test_application_limit_change_rejected(self):
        self.docs["sentence_bert_config"]["max_seq_length"] = 128
        self.rejected("length_configuration_precedence")

    def test_saved_limit_change_rejected(self):
        self.docs["tokenizer"]["truncation"]["max_length"] = 256
        self.rejected("saved_truncation")

    def test_wrapper_limit_change_rejected(self):
        self.docs["tokenizer_config"]["model_max_length"] = 2048
        self.rejected("wrapper_configuration")

    def test_application_exceeds_model_positions(self):
        self.docs["config"]["max_position_embeddings"] = 128
        self.rejected("length_configuration_precedence")

    def test_missing_document_rejected(self):
        self.docs.pop("special_tokens")
        self.rejected("schema_special_tokens")

    def test_static_report_rejects_unrelated_stage_fields(self):
        report = v.initial_report()
        report.update(outcome="PASS", finished_at=v.base.now())
        self.assertFalse(v.validate_schema(report, self.schema, "report"))
        for field in ["intake_approved", "production_promotion_permitted",
                      "candidate_tokenizer_executed", "candidate_classes_imported",
                      "candidate_weights_loaded", "inference_performed"]:
            self.assertNotIn(field, report)
            for value in (True, False):
                changed = copy.deepcopy(report)
                changed[field] = value
                self.assertTrue(v.validate_schema(changed, self.schema, "report"))

    def test_cli_error_keeps_evidence_already_collected(self):
        def fail(args, report):
            report["configuration_bindings"]["inputs_sha256"] = "a" * 64
            report["checks"].append(v.base.check("observed_failure", False, "Fixture failure"))
            raise ValueError("later fixture error")
        output = io.StringIO()
        args = ["--runtime-profile", "profile", "--loader-profile", "base", "--inputs", "inputs",
                "--schema", "schema", "--model-root", "candidate", "--reference-root", "reference"]
        with mock.patch.object(v, "build_report", side_effect=fail), contextlib.redirect_stdout(output):
            code = v.main(args)
        report = json.loads(output.getvalue())
        self.assertEqual(code, 2)
        self.assertEqual(report["outcome"], "ERROR")
        self.assertEqual(report["configuration_bindings"]["inputs_sha256"], "a" * 64)
        self.assertEqual(report["checks"][0]["check_id"], "observed_failure")


class FileTests(Fixture):
    def test_synthetic_catalogue_package_passes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.package(root)
            checks, _, observations = v.validate_model(root, self.model, self.schema, self.profile)
            self.assertTrue(all(c["outcome"] == "PASS" for c in checks), checks)
            self.assertEqual(len(observations), 11)

    def test_missing_vocab_txt_is_candidate_inventory_failure(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.package(root)
            (root / "vocab.txt").unlink()
            checks, _, _ = v.validate_model(root, self.model, self.schema, self.profile)
            self.assertIn("package_inventory", [c["check_id"] for c in checks if c["outcome"] == "FAIL"])

    def test_catalogue_cannot_rename_consumed_file(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.package(root)
            (root / "vocab.txt").rename(root / "other.txt")
            next(a for a in self.model["artifacts"] if a["artifact_id"] == "vocabulary")["path"] = "other.txt"
            checks, _, _ = v.validate_model(root, self.model, self.schema, self.profile)
            self.assertEqual(checks[0]["outcome"], "FAIL")

    def test_changed_bytes_do_not_pass_identity(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.package(root)
            p = root / "tokenizer.json"
            p.write_bytes(p.read_bytes() + b" ")
            checks, _, _ = v.validate_model(root, self.model, self.schema, self.profile)
            self.assertIn("artifact_identities", [c["check_id"] for c in checks if c["outcome"] == "FAIL"])

    def test_outside_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "package"
            root.mkdir()
            self.package(root)
            (root / "vocab.txt").unlink()
            outside = Path(d) / "outside"
            outside.write_text("outside")
            (root / "vocab.txt").symlink_to(outside)
            with self.assertRaises(v.base.InvalidInput):
                v.validate_model(root, self.model, self.schema, self.profile)

    def test_hardlink_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            self.package(root)
            os.link(root / "vocab.txt", root / "alias.txt")
            with self.assertRaises(v.base.InvalidInput):
                v.validate_model(root, self.model, self.schema, self.profile)

    def test_duplicate_json_key_rejected(self):
        with self.assertRaises(v.base.InvalidInput):
            v.base.parse_json(b'{"pad_id":0,"pad_id":5}', self.profile["validation_limits"])

    def test_nonfinite_json_rejected(self):
        for raw in [b'{"x":NaN}', b'{"x":1e999}']:
            with self.assertRaises(v.base.InvalidInput):
                v.base.parse_json(raw, self.profile["validation_limits"])

    def test_vocabulary_newline_handling(self):
        limits = self.profile["validation_limits"]
        self.assertEqual(v.parse_vocabulary(b"a\r\nb\r\n", limits), ["a", "b"])
        self.assertEqual(v.parse_vocabulary(b"a\nb", limits), ["a", "b"])
        self.assertEqual(v.parse_vocabulary("a\u2028b\nc\n".encode(), limits), ["a\u2028b", "c"])

    def test_vocabulary_bad_encoding_or_duplicate_rejected(self):
        for raw in [b"\xff", b"a\na\n", b"\n"]:
            with self.assertRaises(v.base.InvalidInput):
                v.parse_vocabulary(raw, self.profile["validation_limits"])

    def test_json_size_and_depth_bounds(self):
        limits = {**self.profile["validation_limits"], "max_json_bytes": 10}
        with self.assertRaises(v.base.InvalidInput):
            v.base.parse_json(b'{"long":"string"}', limits)
        limits = {**self.profile["validation_limits"], "max_json_depth": 2}
        with self.assertRaises(v.base.InvalidInput):
            v.base.parse_json(b'[[[[1]]]]', limits)

    def test_json_node_bound(self):
        with self.assertRaises(v.base.InvalidInput):
            v.base.parse_json(b'[1,2,3]', {**self.profile["validation_limits"], "max_json_nodes": 2})


class RuntimeTests(Fixture):
    def runtime_fixture(self, root):
        baseline = v.base.load_json(ROOT / "config/model-loader-runtime.json")
        profile = copy.deepcopy(self.profile)
        for entry in baseline["source_files"]:
            p = root / "base" / entry["snapshot_path"]
            p.parent.mkdir(parents=True, exist_ok=True)
            b = ("synthetic base " + entry["snapshot_path"]).encode()
            p.write_bytes(b)
            entry.update(size_bytes=len(b), sha256=v.base.digest(b))
        (root / "base/manifest.json").write_text(json.dumps({
            "profile_id": baseline["profile_id"], "packages": baseline["packages"],
            "source_files": baseline["source_files"]}))
        for entry in profile["source_files"]:
            p = root / "extra" / entry["snapshot_path"]
            p.parent.mkdir(parents=True, exist_ok=True)
            b = ("synthetic extra " + entry["snapshot_path"]).encode()
            p.write_bytes(b)
            entry.update(size_bytes=len(b), sha256=v.base.digest(b))
        receipt = {k: profile[k] for k in ["profile_id", "packages", "source_files", "native_component"]}
        (root / "tokenizer-manifest.json").write_text(json.dumps(receipt))
        return profile, baseline

    def test_offline_reference_binding(self):
        with tempfile.TemporaryDirectory() as d:
            profile, baseline = self.runtime_fixture(Path(d))
            result = v.verify_runtime(profile, baseline, Path(d))
            self.assertEqual(result["outcome"], "PASS")
            self.assertEqual(result["mode"], "offline-reference-source")
            self.assertNotIn("native_binary_checked_here", result)

    def test_tampered_tokenizer_source_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            profile, baseline = self.runtime_fixture(root)
            (root / "extra" / profile["source_files"][0]["snapshot_path"]).write_text("tampered")
            self.assertEqual(v.verify_runtime(profile, baseline, root)["outcome"], "FAIL")

    def test_source_inventory_cannot_omit_a_consumer(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            profile, baseline = self.runtime_fixture(root)
            profile["source_files"].pop()
            self.assertEqual(v.verify_runtime(profile, baseline, root)["outcome"], "FAIL")

    def test_consumer_version_drift_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            profile, baseline = self.runtime_fixture(root)
            profile["packages"]["tokenizers"] = "unreviewed"
            self.assertEqual(v.verify_runtime(profile, baseline, root)["outcome"], "FAIL")

    def test_native_observation_receipt_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            profile, baseline = self.runtime_fixture(root)
            profile["native_component"]["sha256"] = "0" * 64
            self.assertEqual(v.verify_runtime(profile, baseline, root)["outcome"], "FAIL")

    def test_native_digest_must_be_hexadecimal(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            profile, baseline = self.runtime_fixture(root)
            profile["native_component"]["sha256"] = "z" * 64
            receipt = {k: profile[k] for k in ["profile_id", "packages", "source_files", "native_component"]}
            (root / "tokenizer-manifest.json").write_text(json.dumps(receipt))
            result = v.verify_runtime(profile, baseline, root)
            self.assertEqual(result["outcome"], "FAIL")
            self.assertIn("native_component_identity", [c["check_id"] for c in result["checks"] if c["outcome"] == "FAIL"])


if __name__ == "__main__":
    unittest.main()
