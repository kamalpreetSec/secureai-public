"""Independent valid/invalid configuration fixtures; no model/library loading."""
import pathlib,importlib.util,json,copy,tempfile,hashlib,os,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('loader_validation',ROOT/'assurance/loader_validation.py');v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
REAL_DOCUMENTS={
 'modules':[{'idx':0,'name':'0','path':'','type':'sentence_transformers.models.Transformer'},{'idx':1,'name':'1','path':'1_Pooling','type':'sentence_transformers.models.Pooling'},{'idx':2,'name':'2','path':'2_Normalize','type':'sentence_transformers.models.Normalize'}],
 'config':{'_name_or_path':'nreimers/MiniLM-L6-H384-uncased','architectures':['BertModel'],'attention_probs_dropout_prob':0.1,'gradient_checkpointing':False,'hidden_act':'gelu','hidden_dropout_prob':0.1,'hidden_size':384,'initializer_range':0.02,'intermediate_size':1536,'layer_norm_eps':1e-12,'max_position_embeddings':512,'model_type':'bert','num_attention_heads':12,'num_hidden_layers':6,'pad_token_id':0,'position_embedding_type':'absolute','transformers_version':'4.8.2','type_vocab_size':2,'use_cache':True,'vocab_size':30522},
 'pooling_config':{'word_embedding_dimension':384,'pooling_mode_cls_token':False,'pooling_mode_mean_tokens':True,'pooling_mode_max_tokens':False,'pooling_mode_mean_sqrt_len_tokens':False},
 'sentence_bert_config':{'max_seq_length':256,'do_lower_case':False},
 'sentence_transformers_config':{'__version__':{'sentence_transformers':'2.0.0','transformers':'4.6.1','pytorch':'1.8.1'}}}

class FixtureBase(unittest.TestCase):
 def setUp(self):
  data=v.load_json(ROOT/'config/model-inputs.json');self.model=next(x for x in data['model_inputs']['models'] if x['model_id']=='all-minilm-l6-v2-hf');self.contract=copy.deepcopy(self.model['runtime_contract']);self.schema=v.load_json(ROOT/'config/model-loader-config.schema.json');self.docs=copy.deepcopy(REAL_DOCUMENTS)
 def result(self):return v.validate_documents(self.docs,self.contract,self.schema)
 def assert_rejected(self,identity=None):
  checks,_=self.result();failures=[x for x in checks if x['outcome']!='PASS'];self.assertTrue(failures)
  if identity:self.assertIn(identity,[x['check_id'] for x in failures])

class SemanticTests(FixtureBase):
 def test_real_configuration_passes(self):
  checks,effective=self.result();self.assertTrue(all(x['outcome']=='PASS' for x in checks),checks);self.assertEqual(effective['embedding_dimensions'],384);self.assertEqual(effective['pooling_modes'],['mean'])
 def test_custom_class_rejected_without_import(self):
  self.docs['modules'][1]['type']='never_import_this_fixture.CustomPooling';self.assert_rejected('exact_module_class_allowlist')
 def test_unapproved_class_inside_library_namespace_rejected(self):
  self.docs['modules'][1]['type']='sentence_transformers.models.Dense';self.assert_rejected('exact_module_class_allowlist')
 def test_class_reference_requires_exact_case(self):
  self.docs['modules'][1]['type']='sentence_transformers.models.pooling';self.assert_rejected('exact_module_class_allowlist')
 def test_parent_traversal_rejected(self):
  self.docs['modules'][1]['path']='../../outside';self.assert_rejected('relative_module_paths')
 def test_absolute_path_rejected(self):
  self.docs['modules'][1]['path']='/etc';self.assert_rejected('relative_module_paths')
 def test_windows_path_rejected(self):
  self.docs['modules'][1]['path']='C:'+chr(92)+'outside';self.assert_rejected('relative_module_paths')
 def test_dot_segments_rejected(self):
  self.docs['modules'][1]['path']='1_Pooling/../1_Pooling';self.assert_rejected('relative_module_paths')
 def test_unexpected_safe_subdirectory_rejected(self):
  self.docs['modules'][1]['path']='different_pool';self.assert_rejected('expected_component_paths')
 def test_control_character_path_rejected(self):
  self.docs['modules'][1]['path']='1_Pooling\x00';self.assert_rejected('relative_module_paths')
 def test_wrong_module_order_rejected(self):
  self.docs['modules'][1],self.docs['modules'][2]=self.docs['modules'][2],self.docs['modules'][1];self.assert_rejected('module_order_and_identifiers')
 def test_duplicate_index_rejected(self):
  self.docs['modules'][1]['idx']=0;self.assert_rejected('module_order_and_identifiers')
 def test_duplicate_name_rejected(self):
  self.docs['modules'][1]['name']='0';self.assert_rejected('module_order_and_identifiers')
 def test_extra_component_rejected(self):
  self.docs['modules'].append(copy.deepcopy(self.docs['modules'][1]));self.assert_rejected('module_order_and_identifiers')
 def test_missing_component_rejected(self):
  self.docs['modules'].pop();self.assert_rejected('module_order_and_identifiers')
 def test_module_kwargs_override_rejected(self):
  self.docs['modules'][0]['kwargs']={'trust_remote_code':True};self.assert_rejected('schema_modules')
 def test_remote_code_configuration_rejected(self):
  self.docs['config']['auto_map']={'AutoModel':'custom.Model'};self.assert_rejected('schema_config')
 def test_unapproved_loader_arguments_rejected(self):
  self.docs['sentence_bert_config']['model_args']={'trust_remote_code':True};self.assert_rejected('schema_sentence_bert_config')
 def test_dimension_mismatch_rejected(self):
  self.docs['pooling_config']['word_embedding_dimension']=768;self.assert_rejected('cross_component_dimensions')
 def test_transformer_dimension_mismatch_rejected(self):
  self.docs['config']['hidden_size']=768;self.assert_rejected('transformer_architecture')
 def test_changed_architecture_rejected(self):
  self.docs['config']['architectures']=['DifferentModel'];self.assert_rejected('transformer_architecture')
 def test_unapproved_model_reference_rejected(self):
  self.docs['config']['_name_or_path']='external/unapproved';self.assert_rejected('descriptive_reference')
 def test_sequence_length_change_rejected(self):
  self.docs['sentence_bert_config']['max_seq_length']=1024;self.assert_rejected('transformer_loader_settings')
 def test_lowercase_change_rejected(self):
  self.docs['sentence_bert_config']['do_lower_case']=True;self.assert_rejected('transformer_loader_settings')
 def test_legacy_pooling_key_supported(self):
  self.assertTrue(all(c['outcome']=='PASS' for c in self.result()[0]))
 def test_modern_pooling_key_supported(self):
  self.docs['pooling_config']={'embedding_dimension':384,'pooling_mode':'mean'};self.assertTrue(all(c['outcome']=='PASS' for c in self.result()[0]))
 def test_conflicting_dimension_aliases_rejected(self):
  self.docs['pooling_config']['embedding_dimension']=384;self.assert_rejected('pooling_dimension_alias')
 def test_multiple_pooling_modes_rejected(self):
  self.docs['pooling_config']['pooling_mode_max_tokens']=True;self.assert_rejected('pooling_mode')
 def test_changed_pooling_mode_rejected(self):
  self.docs['pooling_config']['pooling_mode_mean_tokens']=False;self.docs['pooling_config']['pooling_mode_max_tokens']=True;self.assert_rejected('pooling_mode')
 def test_legacy_no_active_mode_defaults_to_mean(self):
  self.docs['pooling_config']['pooling_mode_mean_tokens']=False;checks,e=self.result();self.assertTrue(all(c['outcome']=='PASS' for c in checks));self.assertEqual(e['pooling_modes'],['mean'])
 def test_mixed_legacy_and_modern_mode_rejected(self):
  self.docs['pooling_config']['pooling_mode']='mean';self.assert_rejected('pooling_mode')
 def test_saved_version_metadata_is_not_runtime_version(self):
  self.docs['sentence_transformers_config']['__version__']['sentence_transformers']='1.0.0';self.assertTrue(all(c['outcome']=='PASS' for c in self.result()[0]))
 def test_remote_code_enabled_contract_rejected(self):
  self.contract['trust_remote_code']=True;self.assert_rejected('loader_contract_shape')
 def test_missing_required_document_rejected(self):
  del self.docs['pooling_config'];self.assert_rejected('schema_pooling_config')
 def test_nonboolean_mode_rejected(self):
  self.docs['pooling_config']['pooling_mode_mean_tokens']='true';self.assert_rejected('schema_pooling_config')
 def test_json_key_order_does_not_change_semantics(self):
  self.docs=json.loads(json.dumps(self.docs,sort_keys=True));self.assertTrue(all(c['outcome']=='PASS' for c in self.result()[0]))

class FilesystemAndRuntimeTests(FixtureBase):
 def setUp(self):
  super().setUp();self.tmp=tempfile.TemporaryDirectory(prefix='secureai-loader-tests-');self.root=pathlib.Path(self.tmp.name);self.package=self.root/'model';self.package.mkdir();self.profile=v.load_json(ROOT/'config/model-loader-runtime.json')
 def tearDown(self):self.tmp.cleanup()
 def fixture_package(self):
  model=copy.deepcopy(self.model)
  for a in model['artifacts']:
   raw=(json.dumps(self.docs[a['artifact_id']])+'\n').encode() if a['artifact_id'] in v.DOCUMENTS else b'Synthetic identity-only fixture; never loaded.\n'
   p=self.package/a['path'];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw);a['sha256']=hashlib.sha256(raw).hexdigest();a['size_bytes']=len(raw)
  return model
 def reference(self):
  ref=self.root/'reference';ref.mkdir();profile=copy.deepcopy(self.profile)
  for e in profile['source_files']:
   raw=('Reviewed-source placeholder for binding-unit-test: '+e['snapshot_path']).encode();p=ref/e['snapshot_path'];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw);e['sha256']=hashlib.sha256(raw).hexdigest();e['size_bytes']=len(raw)
  (ref/'manifest.json').write_text(json.dumps({'profile_id':profile['profile_id'],'packages':profile['packages'],'source_files':profile['source_files']}))
  return ref,profile
 def test_package_passes_without_normalize_directory(self):
  model=self.fixture_package();checks,e,records,_=v.validate_model(self.package,model,self.schema,self.profile);self.assertTrue(all(c['outcome']=='PASS' for c in checks),checks);self.assertFalse((self.package/'2_Normalize').exists());self.assertEqual(len(records),11)
 def test_catalogue_alias_cannot_substitute_loader_filename(self):
  model=self.fixture_package();a=next(x for x in model['artifacts'] if x['artifact_id']=='pooling_config');old=self.package/a['path'];new=self.package/'1_Pooling/not_config.json';old.rename(new);a['path']='1_Pooling/not_config.json'
  checks,*_=v.validate_model(self.package,model,self.schema,self.profile);self.assertTrue(any(c['check_id']=='consumer_configuration_paths' and c['outcome']=='FAIL' for c in checks))
 def test_even_allowlisted_normalize_config_requires_new_review(self):
  model=self.fixture_package();p=self.package/'2_Normalize/config.json';p.parent.mkdir();raw=b'{"module_input_name":"unexpected_embedding"}';p.write_bytes(raw);model['artifacts'].append({'artifact_id':'normalize_config','path':'2_Normalize/config.json','sha256':hashlib.sha256(raw).hexdigest(),'size_bytes':len(raw)})
  checks,*_=v.validate_model(self.package,model,self.schema,self.profile);self.assertTrue(any(c['check_id']=='normalize_optional_configuration' and c['outcome']=='FAIL' for c in checks))
 def test_missing_pooling_file_rejected(self):
  model=self.fixture_package();(self.package/'1_Pooling/config.json').unlink();checks,*_=v.validate_model(self.package,model,self.schema,self.profile);self.assertEqual(checks[0]['outcome'],'FAIL')
 def test_extra_python_file_rejected(self):
  model=self.fixture_package();(self.package/'unapproved.py').write_text('raise RuntimeError("must never run")');checks,*_=v.validate_model(self.package,model,self.schema,self.profile);self.assertEqual(checks[0]['outcome'],'FAIL')
 def test_symlink_to_outside_rejected(self):
  model=self.fixture_package();(self.package/'1_Pooling/config.json').unlink();(self.package/'1_Pooling/config.json').symlink_to('/etc/passwd')
  with self.assertRaises(v.InvalidInput):v.validate_model(self.package,model,self.schema,self.profile)
 def test_absent_normalize_symlink_is_rejected(self):
  model=self.fixture_package();(self.package/'2_Normalize').symlink_to(self.root/'missing',target_is_directory=True)
  with self.assertRaises(v.InvalidInput):v.validate_model(self.package,model,self.schema,self.profile)
 def test_hardlink_rejected(self):
  model=self.fixture_package();os.link(self.package/'config.json',self.root/'outside')
  with self.assertRaises(v.InvalidInput):v.validate_model(self.package,model,self.schema,self.profile)
 def test_linked_root_rejected(self):
  self.fixture_package();(self.root/'alias').symlink_to(self.package,target_is_directory=True)
  with self.assertRaises(v.InvalidInput):v.scan_inventory(self.root/'alias')
 def test_changed_identity_is_not_clean(self):
  model=self.fixture_package();p=self.package/'config.json';p.write_text(p.read_text().replace('384','385'))
  checks,*_=v.validate_model(self.package,model,self.schema,self.profile);self.assertTrue(any(c['check_id']=='artifact_identities' and c['outcome']=='FAIL' for c in checks))
 def test_json_duplicate_key_rejected(self):
  with self.assertRaises(v.InvalidInput):v.parse_json(b'{"x":1,"x":2}',self.profile['validation_limits'])
 def test_nonfinite_number_rejected(self):
  for value in [b'{"x":NaN}',b'{"x":Infinity}',b'{"x":1e999}']:
   with self.subTest(value=value),self.assertRaises(v.InvalidInput):v.parse_json(value,self.profile['validation_limits'])
 def test_json_depth_limit(self):
  with self.assertRaises(v.InvalidInput):v.parse_json(('['*40+'0'+']'*40).encode(),self.profile['validation_limits'])
 def test_json_size_limit(self):
  limits={**self.profile['validation_limits'],'max_json_bytes':8}
  with self.assertRaises(v.InvalidInput):v.parse_json(b'{"long":123}',limits)
 def test_json_node_limit(self):
  limits={**self.profile['validation_limits'],'max_json_nodes':2}
  with self.assertRaises(v.InvalidInput):v.parse_json(b'[1,2,3]',limits)
 def test_offline_reference_hashes_pass(self):
  ref,p=self.reference();self.assertEqual(v.verify_runtime(p,ref)['outcome'],'PASS')
 def test_tampered_runtime_source_rejected(self):
  ref,p=self.reference();(ref/p['source_files'][0]['snapshot_path']).write_text('modified');self.assertEqual(v.verify_runtime(p,ref)['outcome'],'FAIL')
 def test_missing_runtime_source_rejected(self):
  ref,p=self.reference();(ref/p['source_files'][0]['snapshot_path']).unlink()
  with self.assertRaises(FileNotFoundError):v.verify_runtime(p,ref)
 def test_runtime_version_receipt_drift_rejected(self):
  ref,p=self.reference();manifest=v.load_json(ref/'manifest.json');manifest['packages']['sentence-transformers']='6.3.0';(ref/'manifest.json').write_text(json.dumps(manifest));self.assertEqual(v.verify_runtime(p,ref)['outcome'],'FAIL')
 def test_unsupported_semantic_consumer_version_rejected(self):
  ref,p=self.reference();p['packages']['sentence-transformers']='6.3.0';self.assertEqual(v.verify_runtime(p,ref)['outcome'],'FAIL')
 def test_reference_manifest_without_bindings_rejected(self):
  ref,p=self.reference();p['source_files']=[];(ref/'manifest.json').write_text(json.dumps({'profile_id':p['profile_id'],'packages':p['packages'],'source_files':[]}));self.assertEqual(v.verify_runtime(p,ref)['outcome'],'FAIL')

if __name__=='__main__':unittest.main()
