"""Failure-oriented collector tests; no real model acquisition or inference."""
import copy
import hashlib
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('model_intake', ROOT/'assurance/model_intake.py')
mi=importlib.util.module_from_spec(spec);spec.loader.exec_module(mi)

class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='secureai-intake-test-')
        self.root=pathlib.Path(self.temp.name);self.source=self.root/'source';self.source.mkdir()
        (self.source/'config.json').write_bytes(b'{"value":1}')
        self.model={'artifacts':[{'artifact_id':'config','path':'config.json','role':'model_configuration','expected_format':'json','size_bytes':11,'sha256':hashlib.sha256(b'{"value":1}').hexdigest()}]}
    def tearDown(self):self.temp.cleanup()
    def test_safe_paths(self):
        for name in ('../outside','/root','a//b','a/./b','a/../b','C:evil','a'+chr(92)+'b','a\nfile',''):
            with self.subTest(path=name),self.assertRaises(mi.IntakeError):mi.safe_relative(name)
    def test_valid_nested_path(self):self.assertEqual(str(mi.safe_relative('1_Pooling/config.json')),'1_Pooling/config.json')
    def test_copy_is_private_and_source_unchanged(self):
        target=self.root/'inputs';before=(self.source/'config.json').stat().st_mode
        mi.copy_quarantine(self.source,target,self.model)
        self.assertEqual((target/'config.json').read_bytes(),b'{"value":1}')
        self.assertEqual((target/'config.json').stat().st_mode&0o777,0o400)
        self.assertEqual((self.source/'config.json').stat().st_mode,before)
    def test_missing_file_rejected(self):
        (self.source/'config.json').unlink()
        with self.assertRaisesRegex(mi.IntakeError,'missing='):mi.copy_quarantine(self.source,self.root/'inputs',self.model)
    def test_extra_file_rejected(self):
        (self.source/'unexpected.py').write_text('raise RuntimeError("never execute")')
        with self.assertRaisesRegex(mi.IntakeError,'extra='):mi.copy_quarantine(self.source,self.root/'inputs',self.model)
    def test_symlink_file_rejected(self):
        (self.source/'config.json').unlink();(self.source/'config.json').symlink_to('/etc/passwd')
        with self.assertRaises(mi.IntakeError):mi.inventory(self.source)
    def test_symlink_root_rejected(self):
        alias=self.root/'alias';alias.symlink_to(self.source,target_is_directory=True)
        with self.assertRaises(mi.IntakeError):mi.inventory(alias)
    def test_symlink_directory_rejected(self):
        (self.source/'linked').symlink_to('/etc',target_is_directory=True)
        with self.assertRaises(mi.IntakeError):mi.inventory(self.source)
    def test_hardlink_rejected(self):
        os.link(self.source/'config.json',self.root/'other')
        with self.assertRaises(mi.IntakeError):mi.inventory(self.source)
    def test_fifo_rejected(self):
        os.mkfifo(self.source/'fifo')
        with self.assertRaises(mi.IntakeError):mi.inventory(self.source)
    def test_digest_mismatch_rejected(self):
        (self.source/'config.json').write_bytes(b'{"value":2}')
        with self.assertRaisesRegex(mi.IntakeError,'digest mismatch'):mi.copy_quarantine(self.source,self.root/'inputs',self.model)
    def test_size_mismatch_rejected(self):
        (self.source/'config.json').write_bytes(b'{}')
        with self.assertRaisesRegex(mi.IntakeError,'size mismatch'):mi.copy_quarantine(self.source,self.root/'inputs',self.model)
    def test_duplicate_ids_rejected(self):
        self.model['artifacts'].append(copy.deepcopy(self.model['artifacts'][0]))
        with self.assertRaises(mi.IntakeError):mi.validate_catalog(self.model)
    def test_duplicate_json_keys_rejected(self):
        path=self.root/'bad.json';path.write_text('{"same":1,"same":2}')
        with self.assertRaises(mi.IntakeError):mi.load_json(path)
    def test_nonfinite_json_rejected(self):
        path=self.root/'bad.json';path.write_text('{"number":NaN}')
        with self.assertRaises(mi.IntakeError):mi.load_json(path)
    def test_unknown_binary_not_called_text(self):
        path=self.root/'file';path.write_bytes(b'\xff\x00\x81');self.assertIsNone(mi.detect_format(path))
    def test_extensionless_json_detection(self):self.assertEqual(mi.detect_format(self.source/'config.json'),'json')
    def test_markdown_detection(self):
        path=self.root/'README.md';path.write_text('# Model card\n');self.assertEqual(mi.detect_format(path),'markdown')
    def ma(self,exit_code=0,**changes):
        native={'success':True,'files_scanned':1,'scanner_names':['gguf'],'assets':[{'path':'/input/model','type':'gguf'}],'issues':[]};native.update(changes)
        return {'exit_code':exit_code,'stdout':json.dumps(native),'stderr':'','execution_error':None}
    def test_modelaudit_exact_file_required(self):
        result=mi.modelaudit_result(self.ma(assets=[{'path':'/wrong','type':'gguf'}]),'/input/model','gguf')
        self.assertNotEqual(result['state'],'complete')
    def test_modelaudit_missing_file_success_true_is_blocked(self):
        result=mi.modelaudit_result(self.ma(exit_code=2,files_scanned=0,assets=[]),'/input/model','gguf')
        self.assertIn('scanner_execution_error',result['reason_codes']);self.assertIn('missing_file_coverage',result['reason_codes'])
    def test_modelaudit_inconclusive_marker_blocked(self):
        record=self.ma();native=json.loads(record['stdout']);native['metadata']={'analysis_incomplete':True};record['stdout']=json.dumps(native)
        self.assertIn('scanner_incomplete',mi.modelaudit_result(record,'/input/model','gguf')['reason_codes'])
    def test_modelaudit_wrong_scanner_blocked(self):
        result=mi.modelaudit_result(self.ma(scanner_names=['text']),'/input/model','gguf');self.assertNotEqual(result['state'],'complete')
    def test_modelaudit_invalid_json_blocked(self):
        record=self.ma();record['stdout']='not-json';self.assertIn('invalid_scanner_json',mi.modelaudit_result(record,'/input/model','gguf')['reason_codes'])
    def test_modelaudit_native_critical_preserved(self):
        issue={'severity':'CRITICAL','message':'synthetic'};result=mi.modelaudit_result(self.ma(exit_code=1,issues=[issue]),'/input/model','gguf')
        self.assertEqual(result['issues'][0]['severity'],'CRITICAL')
    def clam(self,exit_code=0,stdout=None):
        return {'exit_code':exit_code,'stdout':stdout or '/input/model: OK\nScanned files: 1\n','stderr':'','execution_error':None}
    def test_clamav_limit_exit_2_blocked(self):
        record=self.clam(2,'/input/model: Heuristics.Limits.Exceeded.MaxFileSize FOUND\nScanned files: 0\n')
        result=mi.clamav_result(record,'/input/model');self.assertNotEqual(result['state'],'complete');self.assertIn('scanner_incomplete',result['reason_codes'])
    def test_clamav_clean_without_file_coverage_blocked(self):
        self.assertNotEqual(mi.clamav_result(self.clam(stdout='/input/model: OK\nScanned files: 0\n'),'/input/model')['state'],'complete')
    def test_clamav_detection_not_clean(self):
        result=mi.clamav_result(self.clam(1,'/input/model: Eicar-Test-Signature FOUND\nScanned files: 1\n'),'/input/model')
        self.assertEqual(result['detections'],['Eicar-Test-Signature'])
    def test_clamav_timeout_text_blocks_even_exit_zero(self):
        result=mi.clamav_result(self.clam(stdout='/input/model: OK\nScanned files: 1\nWARNING: scan timed out\n'),'/input/model')
        self.assertIn('scanner_incomplete',result['reason_codes'])
    def policy(self,rows,code=0):return {'stdout':json.dumps(rows),'exit_code':code,'execution_error':None}
    def test_empty_policy_output_is_error(self):self.assertEqual(mi.conftest_decision(self.policy([]))[0],'ERROR')
    def test_policy_nonzero_with_no_failure_is_error(self):self.assertEqual(mi.conftest_decision(self.policy([{'namespace':'main','successes':1}],1))[0],'ERROR')
    def test_actual_policy_failure_preserved(self):
        record=self.policy([{'namespace':'main','successes':0,'failures':[{'msg':'blocked','metadata':{'code':'policy_not_ready'}}]}],1)
        self.assertEqual(mi.conftest_decision(record),('FAIL',['policy_not_ready']))
    def test_policy_warnings_are_not_silent_pass(self):
        self.assertEqual(mi.conftest_decision(self.policy([{'namespace':'main','successes':1,'warnings':[{'msg':'incomplete'}]}]))[0],'ERROR')
    def test_process_output_is_bounded(self):
        limits={'cpu_seconds':3,'address_space_bytes':512*1024**2,'wall_seconds':5,'output_bytes':1024}
        result=mi.bounded_run([sys.executable,'-B','-c','import sys;sys.stdout.write("x"*100000)'],str(self.root),{'PATH':'/usr/bin:/bin'},limits)
        self.assertEqual(result['execution_error'],'output_limit');self.assertLessEqual(len(result['stdout'].encode())+len(result['stderr'].encode()),1024)
    def test_wall_timeout_kills_process(self):
        limits={'cpu_seconds':3,'address_space_bytes':512*1024**2,'wall_seconds':0.2,'output_bytes':1024}
        result=mi.bounded_run([sys.executable,'-B','-c','import time;time.sleep(20)'],str(self.root),{'PATH':'/usr/bin:/bin'},limits)
        self.assertEqual(result['execution_error'],'wall_timeout')
    def test_scanner_environment_excludes_credentials(self):
        profile=mi.load_json(ROOT/'config/model-intake-toolchain.json');env=mi.clean_environment(profile,'modelaudit')
        self.assertEqual(env['PROMPTFOO_DISABLE_TELEMETRY'],'1');self.assertNotIn('GITHUB_TOKEN',env);self.assertNotIn('AWS_SECRET_ACCESS_KEY',env)
    def test_draft_profile_cannot_admit_pipeline(self):
        profile=mi.load_json(ROOT/'config/model-intake-toolchain.json');self.assertEqual(profile['status'],'DRAFT');self.assertFalse(profile['isolation']['pipeline_admission_enabled'])

    def test_modelaudit_no_scanner_for_supporting_file_is_blocked(self):
        result=mi.modelaudit_result(self.ma(scanner_names=[]),'/input/model','text')
        self.assertIn('unsupported_scanner_coverage',result['reason_codes'])
    def test_clamav_exit_one_without_detection_is_error(self):
        self.assertNotEqual(mi.clamav_result(self.clam(exit_code=1),'/input/model')['state'],'complete')
    def test_policy_failure_with_exit_zero_is_error(self):
        record=self.policy([{'namespace':'main','successes':0,'failures':[{'msg':'blocked'}]}],0)
        self.assertEqual(mi.conftest_decision(record)[0],'ERROR')
    def test_evidence_tampering_blocks_before_policy_execution(self):
        path=self.root/'record.json';path.write_text('{}')
        record={'evidence':[{'path':'record.json','sha256':'0'*64}]}
        with self.assertRaisesRegex(mi.IntakeError,'Evidence digest mismatch'):mi.evaluate(self.root,record,{}, {})
    def test_evidence_symlink_blocks_before_policy_execution(self):
        (self.root/'record.json').symlink_to('/etc/passwd')
        record={'evidence':[{'path':'record.json','sha256':'0'*64}]}
        with self.assertRaises(mi.IntakeError):mi.evaluate(self.root,record,{}, {})
    def test_invalid_expected_hash_rejected(self):
        self.model['artifacts'][0]['sha256']='not-a-hash'
        with self.assertRaises(mi.IntakeError):mi.validate_catalog(self.model)
    def test_empty_artifact_list_rejected(self):
        with self.assertRaises(mi.IntakeError):mi.validate_catalog({'artifacts':[]})
    def test_scan_timeout_is_not_coverage(self):
        record=self.ma();record['execution_error']='wall_timeout'
        self.assertNotEqual(mi.modelaudit_result(record,'/input/model','gguf')['state'],'complete')

class SchemaTests(unittest.TestCase):
    def test_existing_schema_compiles_with_format_checking(self):
        try:import jsonschema
        except ImportError:self.skipTest('Existing build scanner environment has no jsonschema; schema tests run in application assurance environment')
        schema=mi.load_json(ROOT/'config/model-intake-report.schema.json')
        jsonschema.Draft202012Validator.check_schema(schema)
        with self.assertRaises(jsonschema.ValidationError):mi.validate_schema({'started_at':'not-a-time'},schema)

if __name__=='__main__':unittest.main()
