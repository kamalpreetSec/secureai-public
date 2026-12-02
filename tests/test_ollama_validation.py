"""Independent semantic/failure fixtures. No model acquisition, imports or inference."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from assurance import ollama_validation as v


def encode(value):
    return (json.dumps(value, indent=2, allow_nan=False) + '\n').encode()


def string(value):
    raw = value.encode('utf-8')
    return struct.pack('<Q', len(raw)) + raw


def scalar(kind, value):
    return string(value) if kind == 8 else struct.pack('<' + v.FORMATS[kind], value)


def gguf(entries, version=3, tensors=2):
    data = b'GGUF' + struct.pack('<IQQ', version, tensors, len(entries))
    for key, kind, value in entries:
        data += string(key) + struct.pack('<I', kind)
        if kind == 9:
            subtype, values = value
            data += struct.pack('<IQ', subtype, len(values)) + b''.join(scalar(subtype, x) for x in values)
        else:
            data += scalar(kind, value)
    return data


class PackageFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='secureai-ollama-test-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.package = self.root / 'candidate'
        (self.package / 'blobs').mkdir(parents=True)
        self.reference = self.root / 'reference'
        self.reference.mkdir()
        self.data = json.loads((ROOT / 'config/model-inputs.json').read_text())
        self.model = next(m for m in self.data['model_inputs']['models'] if m['model_id'] == 'qwen3-1.7b-ollama')
        self.contract = self.model['ollama_contract']
        self.schema = json.loads((ROOT / 'config/model-ollama.schema.json').read_text())
        self.profile = json.loads((ROOT / 'config/model-ollama-runtime.json').read_text())
        self.entries = []
        for key, wanted in self.contract['gguf']['metadata'].items():
            if wanted['type'] == 9:
                wanted['count'] = 3 if key.endswith('merges') else 4
                values = ['fixture' + str(i) for i in range(wanted['count'])] if wanted['element_type'] == 8 else [1] * wanted['count']
                self.entries.append((key, 9, (wanted['element_type'], values)))
            elif 'sha256' in wanted:
                template = '{% for message in messages %}{{ message.content }}{% endfor %}'
                wanted['size_bytes'], wanted['sha256'] = len(template.encode()), v.base.digest(template.encode())
                self.entries.append((key, 8, template))
            else:
                if key.endswith(('eos_token_id', 'padding_token_id', 'bos_token_id')):
                    wanted['value'] = 1
                self.entries.append((key, wanted['type'], wanted['value']))
        self.contract['gguf']['tensor_count'] = 2
        self.raw = {'config': encode(self.contract['configuration_expected']),
                    'parameters': encode(self.contract['parameters_expected']),
                    'template': b'{{ range .Messages }}{{ .Content }}{{ end }}',
                    'license': ('\n'.join(self.contract['license_markers']) + '\n').encode(),
                    'weights': gguf(self.entries) + b'TEST_TRAILER_NOT_A_REAL_TENSOR_PACKAGE'}
        for item in self.profile['source_files']:
            raw = ('Reviewed-reference fixture for ' + item['path'] + '\n').encode()
            p = self.reference / 'upstream' / item['path']
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(raw)
            item.update(size_bytes=len(raw), sha256=v.base.digest(raw))
        for role, request in self.profile['application_requests'].items():
            model_symbol = 'OLLAMA_MODEL' if role == 'answer' else 'MODEL_NAME'
            source = "OLLAMA_URL = 'http://127.0.0.1:11434/api/chat'\n" + model_symbol + " = 'qwen3:1.7b'\n"
            source += "PROPOSAL_SCHEMA = {'type': 'object'}\n"
            source += "def call():\n    payload = {'model': " + model_symbol + ", 'stream': False, 'think': False, 'options': " + repr(request['options'])
            if role == 'proposal':
                source += ", 'format': PROPOSAL_SCHEMA"
            source += "}\n    return payload\nraise RuntimeError('never execute this reference fixture')\n"
            path = self.reference / 'application' / str(Path(request['source_path']).relative_to('/opt/secureai'))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(source)
            request['source_sha256'] = v.base.digest(source.encode())
        self.install()

    def bind(self):
        self.inputs_path, self.profile_path, self.schema_path = [self.root / n for n in ['inputs.json', 'runtime.json', 'schema.json']]
        self.inputs_path.write_bytes(encode(self.data))
        self.profile['catalogue']['sha256'] = v.base.digest(self.inputs_path.read_bytes())
        self.profile_path.write_bytes(encode(self.profile))
        self.schema_path.write_bytes(encode(self.schema))
        receipt = {'profile_id': v.PROFILE_ID, 'runtime_profile_sha256': v.base.digest(self.profile_path.read_bytes()),
                   'runtime_version': v.VERSION, 'runtime_binary': self.profile['runtime']['binary'],
                   'observed_environment': self.profile['environment']['variables']}
        (self.reference / 'receipt.json').write_bytes(encode(receipt))
        self.args = SimpleNamespace(runtime_profile=self.profile_path, inputs=self.inputs_path, schema=self.schema_path,
                                    reference_root=self.reference, model_root=self.package,
                                    model_id='qwen3-1.7b-ollama', installed_runtime=False)

    def install(self, mutate_manifest=None):
        for path in (self.package / 'blobs').iterdir():
            path.unlink()
        by_id = {a['artifact_id']: a for a in self.model['artifacts']}
        for key, raw in self.raw.items():
            digest = v.base.digest(raw)
            by_id[key].update(path='blobs/sha256-' + digest, sha256=digest, size_bytes=len(raw))
            (self.package / by_id[key]['path']).write_bytes(raw)
        descriptor = lambda k, media: {'mediaType': media, 'digest': 'sha256:' + by_id[k]['sha256'], 'size': by_id[k]['size_bytes']}
        manifest = {'schemaVersion': 2, 'mediaType': self.contract['manifest_media_type'],
                    'config': descriptor('config', self.contract['config_media_type']),
                    'layers': [descriptor(k, self.contract['layer_media_types'][k]) for k in self.contract['layer_order']]}
        if mutate_manifest:
            mutate_manifest(manifest)
        raw = encode(manifest)
        by_id['manifest'].update(path='manifest.json', sha256=v.base.digest(raw), size_bytes=len(raw))
        self.model['source']['immutable_manifest_sha256'] = v.base.digest(raw)
        (self.package / 'manifest.json').write_bytes(raw)
        self.bind()

    def result(self):
        report = v.initial_report()
        effective = v.validate_model(self.package, self.model, self.schema, report)
        report['effective_configuration'] = effective
        return report

    def rejected(self, identity=None):
        report = self.result()
        self.assertFalse(v.successful(report['checks']))
        self.assertTrue(all(a['identity_matches'] for a in report['artifact_observations']))
        if identity:
            self.assertIn(identity, [c['check_id'] for c in report['checks'] if c['outcome'] == 'FAIL'])
        return report

    def change_json(self, key, mutate):
        document = json.loads(self.raw[key]); mutate(document)
        self.raw[key] = encode(document); self.install()

    def change_metadata(self, key, kind=None, value=None):
        self.entries = [(k, (t if kind is None else kind), (x if value is None else value)) if k == key else (k,t,x)
                        for k,t,x in self.entries]
        self.raw['weights'] = gguf(self.entries); self.install()


class SemanticTests(PackageFixture):
    def test_fixture_package_passes_named_checks(self):
        report = self.result(); self.assertTrue(v.successful(report['checks']), report['checks'])
        self.assertEqual(len(report['artifact_observations']), 6)
    def test_manifest_wrong_blob_rejected_with_matching_fixture_hashes(self):
        self.install(lambda d:d['layers'][1].update(digest=d['layers'][3]['digest']))
        self.rejected('manifest_layer_descriptors')
    def test_manifest_wrong_size(self):
        self.install(lambda d:d['layers'][0].update(size=10)); self.rejected('manifest_layer_descriptors')
    def test_manifest_wrong_media(self):
        self.install(lambda d:d['layers'][0].update(mediaType='application/vnd.ollama.image.adapter')); self.rejected('manifest_layer_descriptors')
    def test_manifest_extra_layer(self):
        self.install(lambda d:d['layers'].append(copy.deepcopy(d['layers'][0]))); self.rejected('manifest_structure')
    def test_manifest_missing_layer(self):
        self.install(lambda d:d['layers'].pop()); self.rejected('manifest_structure')
    def test_manifest_duplicate_layer(self):
        self.install(lambda d:d['layers'].__setitem__(1,copy.deepcopy(d['layers'][0]))); self.rejected()
    def test_manifest_wrong_order(self):
        self.install(lambda d:d['layers'].reverse()); self.rejected('manifest_layer_descriptors')
    def test_manifest_external_url(self):
        self.install(lambda d:d['layers'][0].update(urls=['https://external.invalid/model'])); self.rejected('manifest_structure')
    def test_manifest_wrong_version(self):
        self.install(lambda d:d.update(schemaVersion=3)); self.rejected('manifest_structure')
    def test_manifest_wrong_config_descriptor(self):
        self.install(lambda d:d['config'].update(digest=d['layers'][0]['digest'])); self.rejected('manifest_config_descriptor')
    def test_remote_config_field(self):
        self.change_json('config',lambda d:d.update(remote_host='https://external.invalid')); self.rejected('config_structure')
    def test_legacy_architecture_change(self):
        self.change_json('config',lambda d:d.update(architecture='arm64')); self.rejected('configuration_values')
    def test_legacy_rootfs_difference_is_explicitly_bound(self):
        self.change_json('config',lambda d:d['rootfs']['diff_ids'].__setitem__(1,'sha256:'+'a'*64)); self.rejected('configuration_values')
    def test_legacy_template_reference_is_not_fetched(self):
        self.assertTrue(v.successful(self.result()['checks']))
    def test_unknown_parameter(self):
        self.change_json('parameters',lambda d:d.update(unreviewed=True)); self.rejected('parameters_structure')
    def test_changed_temperature(self):
        self.change_json('parameters',lambda d:d.update(temperature=1)); self.rejected('parameter_values')
    def test_string_temperature(self):
        self.change_json('parameters',lambda d:d.update(temperature='0.6')); self.rejected('parameters_structure')
    def test_boolean_top_k(self):
        self.change_json('parameters',lambda d:d.update(top_k=True)); self.rejected('parameters_structure')
    def test_fractional_top_k(self):
        self.change_json('parameters',lambda d:d.update(top_k=1.5)); self.rejected('parameters_structure')
    def test_changed_stop_tokens(self):
        self.change_json('parameters',lambda d:d.update(stop=['wrong'])); self.rejected('parameter_values')
    def test_license_missing_marker(self):
        self.raw['license']=b'Other license'; self.install(); self.rejected('license_text')
    def test_license_wrong_declared_id(self):
        self.model['expected_license']='Other'; self.rejected('license_text')
    def test_license_controls(self):
        self.raw['license']+=b'\x00'; self.install()
        with self.assertRaisesRegex(v.base.InvalidInput,'control'):self.result()
    def test_template_invalid_utf8(self):
        self.raw['template']=b'\xff'; self.install()
        with self.assertRaisesRegex(v.base.InvalidInput,'UTF-8'):self.result()
    def test_template_whitespace_only(self):
        self.raw['template']=b' \n'; self.install(); self.rejected('go_template_text')
    def test_gguf_wrong_architecture(self):
        self.change_metadata('general.architecture',value='llama'); self.rejected('gguf_metadata_values_types')
    def test_gguf_wrong_scalar_type(self):
        self.change_metadata('qwen3.embedding_length',kind=10); self.rejected('gguf_metadata_values_types')
    def test_gguf_extra_metadata(self):
        self.entries.append(('unreviewed.field',8,'extra')); self.raw['weights']=gguf(self.entries); self.install(); self.rejected('gguf_metadata_inventory')
    def test_gguf_missing_metadata(self):
        self.entries=self.entries[1:]; self.raw['weights']=gguf(self.entries); self.install(); self.rejected('gguf_metadata_inventory')
    def test_embedded_template_changed(self):
        self.change_metadata('tokenizer.chat_template',value='changed'); self.rejected('gguf_metadata_values_types')
    def test_special_id_outside_vocabulary(self):
        self.change_metadata('tokenizer.ggml.padding_token_id',value=99); self.rejected('gguf_special_id_ranges')
    def test_gguf_declared_tensor_count(self):
        self.raw['weights']=gguf(self.entries,tensors=3); self.install(); self.rejected('gguf_version_tensor_count')
    def test_metadata_array_count(self):
        self.change_metadata('tokenizer.ggml.tokens',value=(8,['only-one'])); self.rejected('gguf_metadata_values_types')
    def test_duplicate_json_is_not_hidden_by_hash(self):
        self.raw['parameters']=b'{"temperature":0.6,"temperature":0.6}'; self.install()
        with self.assertRaisesRegex(v.base.InvalidInput,'Duplicate JSON'):self.result()
    def test_nonfinite_json(self):
        self.raw['parameters']=b'{"temperature":NaN}'; self.install()
        with self.assertRaisesRegex(v.base.InvalidInput,'Nonfinite'):self.result()
    def test_exponent_overflow_json(self):
        self.raw['parameters']=b'{"temperature":1e999}'; self.install()
        with self.assertRaisesRegex(v.base.InvalidInput,'Nonfinite'):self.result()


class FilesystemTests(PackageFixture):
    def test_changed_bytes_fail_identity(self):
        p=self.package/self.model['artifacts'][0]['path']; raw=p.read_bytes();p.write_bytes(raw.replace(b'2',b'3',1))
        report=self.result(); self.assertIn('artifact_identities',[c['check_id'] for c in report['checks'] if c['outcome']=='FAIL'])
    def test_missing_file(self):
        (self.package/'manifest.json').unlink()
        with self.assertRaisesRegex(v.base.InvalidInput,'inventory'):self.result()
    def test_extra_file(self):
        (self.package/'unexpected.py').write_text('raise RuntimeError()')
        with self.assertRaisesRegex(v.base.InvalidInput,'inventory'):self.result()
    def test_extra_empty_directory(self):
        (self.package/'unexpected').mkdir()
        with self.assertRaisesRegex(v.base.InvalidInput,'directory'):self.result()
    def test_symlink_file(self):
        p=self.package/'manifest.json';p.unlink();p.symlink_to('/etc/passwd')
        with self.assertRaises(v.base.InvalidInput):self.result()
    def test_symlink_root(self):
        link=self.root/'alias';link.symlink_to(self.package,target_is_directory=True)
        with self.assertRaises(v.base.InvalidInput):v.validate_model(link,self.model,self.schema,v.initial_report())
    def test_symlink_directory(self):
        (self.package/'escape').symlink_to('/etc',target_is_directory=True)
        with self.assertRaises(v.base.InvalidInput):self.result()
    def test_hardlink(self):
        os.link(self.package/'manifest.json',self.root/'alias')
        with self.assertRaises(v.base.InvalidInput):self.result()
    def test_fifo(self):
        os.mkfifo(self.package/'pipe')
        with self.assertRaises(v.base.InvalidInput):self.result()
    def test_traversing_catalogue_path(self):
        self.model['artifacts'][1]['path']='../../outside'
        with self.assertRaisesRegex(v.base.InvalidInput,'artifact path'):self.result()
    def test_duplicate_catalogue_id(self):
        self.model['artifacts'][1]['artifact_id']='weights'
        with self.assertRaises(v.base.InvalidInput):self.result()
    def test_malformed_catalogue_hash(self):
        self.model['artifacts'][1]['sha256']='g'*64
        with self.assertRaisesRegex(v.base.InvalidInput,'SHA-256'):self.result()
    def test_boolean_catalogue_size(self):
        self.model['artifacts'][1]['size_bytes']=True
        with self.assertRaises(v.base.InvalidInput):self.result()
    def test_manifest_catalogue_identity(self):
        self.model['source']['immutable_manifest_sha256']='a'*64
        with self.assertRaisesRegex(v.base.InvalidInput,'manifest mismatch'):self.result()
    def test_changed_relationships(self):
        self.model['relationships'].pop()
        with self.assertRaisesRegex(v.base.InvalidInput,'relationships'):self.result()
    def test_metadata_open_rejects_links(self):
        p=self.root/'linked';p.symlink_to('/etc/passwd')
        with self.assertRaises(OSError):v.inspect_gguf(self.root,'linked',self.contract['limits'])
    def test_changed_during_second_hash(self):
        original=v.base.read_file;count=0
        def read(*args,**kwargs):
            nonlocal count
            result=original(*args,**kwargs);count+=1
            if count==7:result=(result[0],{**result[1],'sha256':'f'*64})
            return result
        with mock.patch.object(v.base,'read_file',side_effect=read):report=self.result()
        self.assertIn('package_unchanged',[c['check_id'] for c in report['checks'] if c['outcome']=='FAIL'])


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.limits=copy.deepcopy(json.loads((ROOT/'config/model-inputs.json').read_text())['model_inputs']['models'][0]['ollama_contract']['limits'])
    def parse(self,raw):return v.MetadataReader(io.BytesIO(raw),self.limits).parse()
    def test_reads_only_metadata(self):
        raw=gguf([('general.architecture',8,'qwen3')]);r=self.parse(raw+b'NOT_TENSOR_DATA')
        self.assertEqual(r['metadata_end'],len(raw))
    def test_bad_magic(self):
        with self.assertRaisesRegex(v.base.InvalidInput,'magic'):self.parse(b'BAD!'+b'\0'*20)
    def test_bad_version(self):
        with self.assertRaisesRegex(v.base.InvalidInput,'version'):self.parse(gguf([('a',8,'b')],version=2))
    def test_truncated_header(self):
        with self.assertRaisesRegex(v.base.InvalidInput,'Truncated'):self.parse(b'GGUF')
    def test_duplicate_keys(self):
        with self.assertRaisesRegex(v.base.InvalidInput,'Duplicate'):self.parse(gguf([('a',8,'b'),('a',8,'c')]))
    def test_unsupported_type(self):
        raw=b'GGUF'+struct.pack('<IQQ',3,2,1)+string('a')+struct.pack('<I',99)
        with self.assertRaisesRegex(v.base.InvalidInput,'Unsupported'):self.parse(raw)
    def test_nested_array(self):
        raw=b'GGUF'+struct.pack('<IQQ',3,2,1)+string('a')+struct.pack('<IIQ',9,9,1)
        with self.assertRaisesRegex(v.base.InvalidInput,'array element'):self.parse(raw)
    def test_oversized_array(self):
        raw=b'GGUF'+struct.pack('<IQQ',3,2,1)+string('a')+struct.pack('<IIQ',9,8,2**63)
        with self.assertRaisesRegex(v.base.InvalidInput,'element limit'):self.parse(raw)
    def test_oversized_string(self):
        raw=b'GGUF'+struct.pack('<IQQQ',3,2,1,2**63)
        with self.assertRaisesRegex(v.base.InvalidInput,'string byte'):self.parse(raw)
    def test_invalid_utf8(self):
        raw=b'GGUF'+struct.pack('<IQQQ',3,2,1,1)+b'\xff'
        with self.assertRaisesRegex(v.base.InvalidInput,'UTF-8'):self.parse(raw)
    def test_invalid_boolean(self):
        with self.assertRaisesRegex(v.base.InvalidInput,'boolean'):self.parse(gguf([('a',7,2)]))
    def test_nonfinite_float(self):
        with self.assertRaisesRegex(v.base.InvalidInput,'Nonfinite'):self.parse(gguf([('a',6,float('inf'))]))
    def test_node_limit(self):
        self.limits['max_value_nodes']=1
        with self.assertRaisesRegex(v.base.InvalidInput,'value count'):self.parse(gguf([('a',9,(5,[1,2]))]))
    def test_metadata_byte_limit(self):
        self.limits['max_metadata_bytes']=24
        with self.assertRaisesRegex(v.base.InvalidInput,'byte limit'):self.parse(gguf([('a',8,'b')]))
    def test_metadata_count_limit(self):
        with self.assertRaisesRegex(v.base.InvalidInput,'key count'):self.parse(b'GGUF'+struct.pack('<IQQ',3,2,99999))
    def test_tensor_count_limit(self):
        with self.assertRaisesRegex(v.base.InvalidInput,'tensor count'):self.parse(gguf([('a',8,'b')],tensors=99999))
    def test_invalid_key(self):
        with self.assertRaisesRegex(v.base.InvalidInput,'metadata key'):self.parse(gguf([('../outside',8,'b')]))


class ReportTests(PackageFixture):
    def test_complete_fixture_report_passes(self):
        report=v.build_report(self.args);self.assertEqual(report['outcome'],'PASS')
        self.assertFalse(v.validate_schema(report,self.schema,'report'))
        self.assertEqual(report['effective_configuration']['application_options']['answer']['temperature'],0)
        self.assertEqual(report['effective_configuration']['application_options']['answer']['num_predict'],256)
        self.assertEqual(report['effective_configuration']['application_options']['proposal']['num_predict'],512)
    def test_runtime_version_drift(self):
        self.profile['runtime']['version']='0.40.14';self.bind()
        with self.assertRaisesRegex(v.base.InvalidInput,'Unsupported consumer'):v.build_report(self.args)
    def test_source_url_not_pinned(self):
        self.profile['source_files'][0]['url']=self.profile['source_files'][0]['url'].replace(v.COMMIT,'main');self.bind()
        with self.assertRaises(v.base.InvalidInput):v.build_report(self.args)
    def test_source_byte_tampering(self):
        p=self.reference/'upstream/server/images.go';p.write_text('tampered')
        report=v.initial_report()
        with self.assertRaisesRegex(v.base.InvalidInput,'source identity'):v.build_report(self.args,report)
        self.assertTrue(report['checks']);self.assertTrue(report['configuration_bindings'])
        self.assertTrue(any(c['outcome']=='FAIL' for c in report['checks']))
    def test_missing_source(self):
        (self.reference/'upstream/server/images.go').unlink()
        with self.assertRaises(OSError):v.build_report(self.args)
    def test_duplicate_source_path(self):
        self.profile['source_files'][0]['path']=self.profile['source_files'][1]['path'];self.bind()
        with self.assertRaisesRegex(v.base.InvalidInput,'inventory'):v.build_report(self.args)
    def test_receipt_profile_binding(self):
        p=self.reference/'receipt.json';d=json.loads(p.read_text());d['runtime_profile_sha256']='f'*64;p.write_bytes(encode(d))
        with self.assertRaisesRegex(v.base.InvalidInput,'receipt does not bind'):v.build_report(self.args)
    def test_catalogue_binding(self):
        d=json.loads(self.inputs_path.read_text());d['model_inputs']['owner']='changed';self.inputs_path.write_bytes(encode(d))
        with self.assertRaisesRegex(v.base.InvalidInput,'catalogue binding'):v.build_report(self.args)
    def test_application_tamper(self):
        (self.reference/'application/orchestrator/main.py').write_text('tampered')
        with self.assertRaisesRegex(v.base.InvalidInput,'source identity'):v.build_report(self.args)
    def test_application_semantic_mismatch_even_when_hash_rebound(self):
        p=self.reference/'application/orchestrator/main.py';p.write_text(p.read_text().replace("'num_predict': 256","'num_predict': 999"))
        self.profile['application_requests']['answer']['source_sha256']=v.base.digest(p.read_bytes());self.bind()
        with self.assertRaisesRegex(v.base.InvalidInput,'request payload'):v.build_report(self.args)
    def test_initial_report_has_no_unrelated_flags(self):
        report=v.initial_report()
        for name in ['intake_approved','production_promotion_permitted','candidate_tokenizer_executed','candidate_classes_imported','candidate_weights_loaded','inference_performed']:
            self.assertNotIn(name,report)
    def test_pass_report_rejects_failed_check(self):
        report=v.build_report(self.args);report['checks'][0]['outcome']='FAIL'
        self.assertTrue(v.validate_schema(report,self.schema,'report'))
    def test_pass_report_rejects_missing_artifact(self):
        report=v.build_report(self.args);report['artifact_observations'].pop()
        self.assertTrue(v.validate_schema(report,self.schema,'report'))
    def test_cli_error_is_json_preserves_bindings(self):
        p=self.reference/'upstream/server/images.go';p.write_text('tampered')
        argv=['--runtime-profile',str(self.profile_path),'--inputs',str(self.inputs_path),'--schema',str(self.schema_path),
              '--model-root',str(self.package),'--reference-root',str(self.reference)]
        out=io.StringIO()
        with contextlib.redirect_stdout(out):code=v.main(argv)
        report=json.loads(out.getvalue());self.assertEqual(code,2);self.assertEqual(report['outcome'],'ERROR')
        self.assertTrue(report['configuration_bindings']);self.assertTrue(report['checks'])
        self.assertFalse(v.validate_schema(report,self.schema,'report'))
    def test_cli_success_exit(self):
        argv=['--runtime-profile',str(self.profile_path),'--inputs',str(self.inputs_path),'--schema',str(self.schema_path),
              '--model-root',str(self.package),'--reference-root',str(self.reference)]
        out=io.StringIO()
        with contextlib.redirect_stdout(out):code=v.main(argv)
        self.assertEqual(code,0);self.assertEqual(json.loads(out.getvalue())['outcome'],'PASS')


class EvidenceTests(PackageFixture):
    def test_separate_json_and_text_limits(self):
        self.contract['limits']['max_text_bytes']=128
        self.assertGreater(len(self.raw['config']),128)
        self.assertTrue(v.successful(self.result()['checks']))
    def test_contract_boolean_type_has_boolean_value(self):
        self.contract['gguf']['metadata']['tokenizer.ggml.add_bos_token']['value']=0
        self.assertTrue(v.validate_schema(self.contract,self.schema,'package_contract'))
    def test_contract_string_type_has_string_value(self):
        self.contract['gguf']['metadata']['general.architecture']['value']=123
        self.assertTrue(v.validate_schema(self.contract,self.schema,'package_contract'))
    def test_contract_integer_type_rejects_boolean(self):
        self.contract['gguf']['metadata']['qwen3.block_count']['value']=True
        self.assertTrue(v.validate_schema(self.contract,self.schema,'package_contract'))
    def test_pass_report_requires_hash_bindings(self):
        report=v.build_report(self.args);report['configuration_bindings'].pop('inputs_sha256')
        self.assertTrue(v.validate_schema(report,self.schema,'report'))
    def test_report_effective_configuration_is_closed(self):
        report=v.build_report(self.args);report['effective_configuration']['unreviewed']=True
        self.assertTrue(v.validate_schema(report,self.schema,'report'))
    def test_cli_semantic_failure_exit_and_report(self):
        self.change_json('parameters',lambda d:d.update(temperature=1))
        argv=['--runtime-profile',str(self.profile_path),'--inputs',str(self.inputs_path),'--schema',str(self.schema_path),
              '--model-root',str(self.package),'--reference-root',str(self.reference)]
        out=io.StringIO()
        with contextlib.redirect_stdout(out):code=v.main(argv)
        report=json.loads(out.getvalue());self.assertEqual(code,1);self.assertEqual(report['outcome'],'FAIL')
        self.assertEqual(len(report['artifact_observations']),6)
        self.assertTrue(all(x['identity_matches'] for x in report['artifact_observations']))
        self.assertFalse(v.validate_schema(report,self.schema,'report'))
    def test_cli_partial_observations_preserved_on_error(self):
        self.raw['parameters']=b'{"temperature":NaN}';self.install()
        argv=['--runtime-profile',str(self.profile_path),'--inputs',str(self.inputs_path),'--schema',str(self.schema_path),
              '--model-root',str(self.package),'--reference-root',str(self.reference)]
        out=io.StringIO()
        with contextlib.redirect_stdout(out):code=v.main(argv)
        report=json.loads(out.getvalue());self.assertEqual(code,2)
        self.assertTrue(report['artifact_observations']);self.assertTrue(report['configuration_bindings'])
        self.assertFalse(v.validate_schema(report,self.schema,'report'))
    def installed_reader(self,bad=False):
        original=v.base.read_file
        def reader(root,relative,*args,**kwargs):
            full=Path(root)/relative
            if str(full)=='/usr/local/bin/ollama':
                identity=self.profile['runtime']['binary']
                return None,{'size_bytes':identity['size_bytes'],'sha256':'f'*64 if bad else identity['sha256']}
            if str(full) in v.APP_PATHS.values():
                raw=(self.reference/'application'/str(full.relative_to('/opt/secureai'))).read_bytes()
                return None,{'size_bytes':len(raw),'sha256':v.base.digest(raw)}
            return original(root,relative,*args,**kwargs)
        return reader
    def test_installed_binding_branch_with_mocked_observations(self):
        self.args.installed_runtime=True
        with mock.patch.object(v.base,'read_file',side_effect=self.installed_reader()):report=v.build_report(self.args)
        self.assertEqual(report['outcome'],'PASS')
        self.assertIn('installed_binary_application_binding',[c['check_id'] for c in report['checks']])
    def test_installed_binding_rejects_binary_change(self):
        self.args.installed_runtime=True
        with mock.patch.object(v.base,'read_file',side_effect=self.installed_reader(True)):
            with self.assertRaisesRegex(v.base.InvalidInput,'binary identity changed'):v.build_report(self.args)


if __name__=='__main__':unittest.main()
