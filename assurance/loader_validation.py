"""Static MiniLM module-loader configuration checks; never import candidate classes or load weights.

PASS is limited to this reviewed static profile. Full intake, tokenizer semantics,
Ollama validation and actual first-load compatibility remain separate gates.
"""
import argparse
import copy
import datetime as dt
import hashlib
import importlib.metadata as metadata
import json
import math
import os
import pathlib
import stat
import sys

PROFILE_ID = 'minilm-st6.2.0-tf5.22.1-static-v1'
# Compatibility guards for the implementations from which these semantics were reviewed.
SUPPORTED_CONSUMERS = {'sentence-transformers':'6.2.0','transformers':'5.22.1'}
REQUIRED_SOURCES = {
 'packages/sentence_transformers/__init__.py',
 'packages/sentence_transformers/util/deprecated_import.py',
 'packages/sentence_transformers/util/misc.py',
 'packages/sentence_transformers/util/file_io.py',
 'packages/sentence_transformers/base/model.py',
 'packages/sentence_transformers/base/modules/module.py',
 'packages/sentence_transformers/base/modules/transformer.py',
 'packages/sentence_transformers/base/modules/normalize.py',
 'packages/sentence_transformers/sentence_transformer/model.py',
 'packages/sentence_transformers/sentence_transformer/modules/__init__.py',
 'packages/sentence_transformers/sentence_transformer/modules/pooling.py',
 'packages/transformers/configuration_utils.py',
 'packages/transformers/models/auto/configuration_auto.py',
 'packages/transformers/models/auto/processing_auto.py',
 'packages/transformers/models/auto/tokenization_auto.py',
 'packages/transformers/models/bert/configuration_bert.py',
 'application/rag/embeddings.py',
}
DOCUMENTS = {'modules':'modules','config':'transformer_config','pooling_config':'pooling_config',
             'sentence_bert_config':'sentence_bert_config','sentence_transformers_config':'sentence_transformers_config'}
LEGACY_MODES = {'pooling_mode_cls_token':'cls','pooling_mode_mean_tokens':'mean',
 'pooling_mode_max_tokens':'max','pooling_mode_mean_sqrt_len_tokens':'mean_sqrt_len_tokens',
 'pooling_mode_weightedmean_tokens':'weightedmean','pooling_mode_lasttoken':'lasttoken'}

class InvalidInput(ValueError):
    pass

def now():return dt.datetime.now(dt.timezone.utc).isoformat()
def digest(data):return hashlib.sha256(data).hexdigest()
def safe_path(value,allow_empty=False):
    if value == '' and allow_empty:return pathlib.PurePosixPath('.')
    if not isinstance(value,str) or not value or value.startswith('/'):
        raise InvalidInput('Expected a non-rooted relative path')
    if any(ord(x)<32 or ord(x)==127 for x in value) or chr(92) in value or ':' in value:
        raise InvalidInput('Invalid relative-path characters')
    if any(x in ('','.','..') for x in value.split('/')):
        raise InvalidInput('Ambiguous or traversing relative path')
    return pathlib.PurePosixPath(value)

def root_path(root):
    result=pathlib.Path(os.path.abspath(root))
    for part in [result]+list(result.parents):
        if part.is_symlink():raise InvalidInput('Linked root/ancestor is forbidden')
    if not result.is_dir():raise InvalidInput('Root directory does not exist')
    return result

def read_file(root,relative,limit,retain=True):
    """Traverse trusted root by directory descriptors; never follow candidate links."""
    root=root_path(root);parts=safe_path(relative).parts
    parent=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
            os.close(parent);parent=child
        fd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        with os.fdopen(fd,'rb') as stream:
            before=os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1:raise InvalidInput('Expected an unlinked regular file')
            if before.st_size>limit:raise InvalidInput('File exceeds configured size bound')
            h=hashlib.sha256();chunks=[];total=0
            while True:
                part=stream.read(min(4194304,limit-total+1))
                if not part:break
                total+=len(part)
                if total>limit:raise InvalidInput('File grew beyond configured bound')
                h.update(part)
                if retain:chunks.append(part)
            after=os.fstat(stream.fileno())
            if (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):raise InvalidInput('File changed while reading')
            return b''.join(chunks) if retain else None,{'size_bytes':total,'sha256':h.hexdigest()}
    finally:os.close(parent)

def scan_inventory(root):
    root=root_path(root);files=set()
    for base,dirs,names in os.walk(root,followlinks=False):
        for name in dirs+names:
            path=pathlib.Path(base)/name;info=path.lstat()
            if stat.S_ISLNK(info.st_mode):raise InvalidInput('Symlink inside package')
            if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):raise InvalidInput('Special file inside package')
            if stat.S_ISREG(info.st_mode):
                if info.st_nlink!=1:raise InvalidInput('Hardlinked package file')
                value=path.relative_to(root).as_posix();safe_path(value);files.add(value)
    return files

def parse_json(raw,limits):
    if len(raw)>limits['max_json_bytes']:raise InvalidInput('JSON size bound exceeded')
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:raise InvalidInput('Duplicate JSON object key')
            result[k]=v
        return result
    def reject(value):raise InvalidInput('Nonfinite JSON value')
    try:obj=json.loads(raw.decode('utf-8'),object_pairs_hook=unique,parse_constant=reject)
    except (UnicodeDecodeError,json.JSONDecodeError,RecursionError) as exc:raise InvalidInput('Malformed or excessively nested JSON') from exc
    stack=[(obj,0)];nodes=0
    while stack:
        value,depth=stack.pop();nodes+=1
        if depth>limits['max_json_depth'] or nodes>limits['max_json_nodes']:raise InvalidInput('JSON complexity bound exceeded')
        if isinstance(value,float) and not math.isfinite(value):raise InvalidInput('Nonfinite JSON numeric value')
        if isinstance(value,dict):stack.extend((v,depth+1) for v in value.values())
        elif isinstance(value,list):stack.extend((v,depth+1) for v in value)
    return obj

def load_json(path,limits=None):
    limits=limits or {'max_json_bytes':4194304,'max_json_depth':64,'max_json_nodes':200000}
    path=pathlib.Path(path);raw,_=read_file(path.parent,path.name,limits['max_json_bytes'])
    return parse_json(raw,limits)

def check(identity,passed,message):
    return {'check_id':identity,'outcome':'PASS' if passed else 'FAIL','message':message}

def verify_runtime(profile,reference_root=None,installed=False):
    checks=[]
    checks.append(check('supported_runtime_profile',profile.get('profile_id')==PROFILE_ID and all(profile.get('packages',{}).get(k)==v for k,v in SUPPORTED_CONSUMERS.items()),'The semantic implementation matches the reviewed consumer versions/profile'))
    entries=profile.get('source_files',[]);names=[x['snapshot_path'] for x in entries]
    checks.append(check('runtime_reference_inventory',len(names)==len(set(names)) and set(names)==REQUIRED_SOURCES,'All required loader-source bindings exist once'))
    observed=[]
    if installed:
        versions={k:metadata.version(k) for k in profile['packages']}
        checks.append(check('installed_package_versions',versions==profile['packages'],'Installed runtime versions match the recorded baseline'))
    else:
        if reference_root is None:raise InvalidInput('Reference-source root is required')
        reference_root=root_path(reference_root);manifest=load_json(reference_root/'manifest.json')
        checks.append(check('reference_package_versions',manifest.get('profile_id')==profile['profile_id'] and manifest.get('packages')==profile['packages'] and manifest.get('source_files')==entries,'Offline source receipt matches the recorded deployment baseline'))
    for item in entries:
        safe_path(item['snapshot_path'])
        if installed:
            # Runtime lib64 is a trusted venv symlink; resolve it only within this reviewed installation.
            if profile['reference_environment']!='/opt/secureai/venv':raise InvalidInput('Unexpected reference installation')
            if item['snapshot_path'].startswith('packages/'):
                expected=pathlib.Path('/opt/secureai/venv/lib64/python3.11/site-packages')/item['snapshot_path'][len('packages/'):]
                path=pathlib.Path(item['installed_path'])
                if path!=expected or not path.resolve().is_relative_to(pathlib.Path('/opt/secureai/venv').resolve()):raise InvalidInput('Runtime source outside reviewed installation')
            else:
                path=pathlib.Path(item['installed_path'])
                if path!=pathlib.Path('/opt/secureai/rag/embeddings.py'):raise InvalidInput('Unexpected application source path')
            path=path.resolve(strict=True);_,actual=read_file(path.parent,path.name,16777216,False)
        else:_,actual=read_file(reference_root,item['snapshot_path'],16777216,False)
        okay=actual['sha256']==item['sha256'] and actual['size_bytes']==item['size_bytes']
        observed.append({'path':item['snapshot_path'],'observed_sha256':actual['sha256'],'matches':okay})
    checks.append(check('runtime_source_hashes',all(x['matches'] for x in observed),'Selected loader-source bytes match the recorded baseline'))
    return {'mode':'installed-runtime' if installed else 'offline-reference-source','checks':checks,'files':observed,
            'outcome':'PASS' if all(c['outcome']=='PASS' for c in checks) else 'FAIL',
            'target_runtime_verified':installed,'source_executed':False}

def validate_documents(documents,contract,schema):
    """Semantic tests call this layer directly; immutable-byte checks are separate."""
    from jsonschema import Draft202012Validator
    checks=[];schema_ok=True
    for artifact_id,definition in DOCUMENTS.items():
        if artifact_id not in documents:
            checks.append(check('schema_'+artifact_id,False,'Required configuration document missing'));schema_ok=False;continue
        local={'$schema':schema['$schema'],'$defs':schema['$defs'],'$ref':'#/$defs/'+definition}
        Draft202012Validator.check_schema(local)
        errors=list(Draft202012Validator(local).iter_errors(documents[artifact_id]))[:10]
        if errors:schema_ok=False
        checks.append(check('schema_'+artifact_id,not errors,'Structure accepted' if not errors else '; '.join(e.message[:240] for e in errors)))
    if not schema_ok:return checks,{}
    layout=contract.get('module_layout',[]);types=contract.get('allowed_module_types',[]);modules=documents['modules']
    good_contract=(contract.get('loader_profile_id')==PROFILE_ID and contract.get('trust_remote_code') is False and contract.get('local_files_only_after_acquisition') is True and contract.get('normalize_embeddings') is True and len(layout)==3 and len(types)==3 and len(set(types))==3 and [x['role'] for x in layout]==['transformer','pooling','normalize'])
    checks.append(check('loader_contract_shape',good_contract,'Contract declares reviewed runtime, three component roles and restricted loading'))
    if not good_contract:return checks,{}
    classes_ok=len(modules)==len(layout) and all(x['type'] in types for x in modules)
    checks.append(check('exact_module_class_allowlist',classes_ok,'Every class reference is explicitly allowlisted; none is imported'))
    order_ok=len(modules)==len(layout) and all(type(x['idx']) is int and x['idx']==expected['idx'] and x['name']==expected['name'] and x['type']==types[i] for i,(x,expected) in enumerate(zip(modules,layout)))
    checks.append(check('module_order_and_identifiers',order_ok,'Component order, numeric indices, names and classes match the approved layout'))
    safe=True
    for x in modules:
        try:safe_path(x['path'],True)
        except InvalidInput:safe=False
    checks.append(check('relative_module_paths',safe,'Module paths contain no roots, traversal, ambiguous segments or unsafe characters'))
    matches=len(modules)==len(layout) and all(x['path']==expected['path'] for x,expected in zip(modules,layout))
    checks.append(check('expected_component_paths',matches,'Each component selects only its expected package location'))
    cfg=documents['config'];architecture=contract['architecture_constraints'];dimension=contract['embedding_dimensions']
    architecture_ok=all(cfg.get(k)==v for k,v in architecture.items()) and cfg.get('hidden_size')==dimension and cfg['hidden_size']%cfg['num_attention_heads']==0
    ref=contract['loader_settings']['descriptive_model_reference']
    checks.append(check('transformer_architecture',architecture_ok,'BERT architecture, sizes and dimensions match the approved model contract'))
    checks.append(check('descriptive_reference',cfg.get('_name_or_path',ref)==ref,'Descriptive model reference matches the reviewed candidate; no alternate repository is selected'))
    legacy=documents['sentence_bert_config'];settings=contract['loader_settings']
    max_ok=type(legacy['max_seq_length']) is int and legacy['max_seq_length']==settings['max_seq_length'] and legacy['max_seq_length']<=cfg['max_position_embeddings']
    checks.append(check('transformer_loader_settings',max_ok and legacy['do_lower_case'] is settings['do_lower_case'],'Legacy sequence-length and lowercasing inputs match the reviewed consumer contract'))
    pool=copy.deepcopy(documents['pooling_config']);both='word_embedding_dimension' in pool and 'embedding_dimension' in pool
    pool_dimension=pool.get('embedding_dimension',pool.get('word_embedding_dimension'))
    checks.append(check('pooling_dimension_alias',not both,'Accept one supported dimension spelling; reject conflicting or ambiguous aliases'))
    checks.append(check('cross_component_dimensions',type(pool_dimension) is int and pool_dimension==dimension==cfg['hidden_size'],'Pooling and Transformer dimensions agree with the embedding contract'))
    legacy_keys=[k for k in LEGACY_MODES if k in pool];ambiguous=bool(legacy_keys) and 'pooling_mode' in pool
    if 'pooling_mode' in pool:modes=pool['pooling_mode'] if isinstance(pool['pooling_mode'],list) else [pool['pooling_mode']]
    else:modes=[mode for key,mode in LEGACY_MODES.items() if pool.get(key,False)] or ['mean']
    checks.append(check('pooling_mode',not ambiguous and modes==[settings['pooling_mode']] and pool.get('include_prompt',True) is settings['include_prompt'],'Effective pooling uses the approved single mode, including reviewed legacy/default behavior'))
    effective={'module_types':[x['type'] for x in modules],'component_paths':[x['path'] for x in modules],
      'embedding_dimensions':dimension,'pooling_modes':modes,'normalize_uses_framework_defaults':True,
      'max_seq_length':legacy['max_seq_length'],'additional_lowercasing':legacy['do_lower_case'],
      'historical_saved_versions':documents['sentence_transformers_config']['__version__']}
    return checks,effective


def validate_model(model_root,model,schema,profile):
    checks=[];root=root_path(model_root);expected=model['artifacts'];ids=[a['artifact_id'] for a in expected];paths=[a['path'] for a in expected]
    if len(ids)!=len(set(ids)) or len(paths)!=len(set(paths)):raise InvalidInput('Duplicate artifact catalogue entry')
    for path in paths:safe_path(path)
    observed=scan_inventory(root)
    checks.append(check('package_inventory',observed==set(paths),'Exact reviewed artifact inventory; missing='+str(sorted(set(paths)-observed))+' extra='+str(sorted(observed-set(paths)))))
    if observed!=set(paths):return checks,{},[],{}
    layout=model['runtime_contract']['module_layout']
    def under(folder,name):return folder+'/'+name if folder else name
    # These are filenames read by the pinned consumers, not arbitrary artifact aliases.
    consumed={'modules':'modules.json','config':under(layout[0]['path'],'config.json'),
      'sentence_bert_config':under(layout[0]['path'],'sentence_bert_config.json'),
      'sentence_transformers_config':'config_sentence_transformers.json',
      'pooling_config':under(layout[1]['path'],'config.json'),'weights':under(layout[0]['path'],'model.safetensors')}
    by_id={x['artifact_id']:x for x in expected}
    filenames_ok=all(identity in by_id and by_id[identity]['path']==path for identity,path in consumed.items())
    checks.append(check('consumer_configuration_paths',filenames_ok,'Catalogue paths match the filenames actually selected by the reviewed loaders'))
    if not filenames_ok:return checks,{},[],{}
    records=[];documents={};limits=profile['validation_limits']
    for a in expected:
        retain=a['artifact_id'] in DOCUMENTS
        bound=limits['max_json_bytes'] if retain else a['size_bytes']
        raw,record=read_file(root,a['path'],bound,retain)
        okay=record['sha256']==a['sha256'] and record['size_bytes']==a['size_bytes']
        record.update(artifact_id=a['artifact_id'],path=a['path'],identity_matches=okay)
        records.append(record)
        if retain:documents[a['artifact_id']]=parse_json(raw,limits)
    checks.append(check('artifact_identities',all(x['identity_matches'] for x in records),'Actual sizes and SHA-256 hashes match the unchanged artifact catalogue'))
    semantic,effective=validate_documents(documents,model['runtime_contract'],schema);checks.extend(semantic)
    # Required files come from the trusted catalogue, never from candidate class/path strings.
    by_id={x['artifact_id']:x for x in expected};required_ok=True
    for component in model['runtime_contract']['module_layout']:
        safe_path(component['path'],True)
        for identity in component['required_artifact_ids']:
            if identity not in by_id:required_ok=False;continue
            path=by_id[identity]['path'];safe_path(path)
            if component['path'] and not path.startswith(component['path']+'/'):required_ok=False
            if not (root/path).is_file():required_ok=False
    checks.append(check('required_component_files',required_ok,'Approved component locations contain their required catalogue files'))
    normalize=model['runtime_contract']['module_layout'][2]
    default_ok=(normalize['allow_missing_configuration'] is True and normalize['configuration_artifact_id'] is None and normalize['required_artifact_ids']==[] and not (root/normalize['path']/'config.json').exists())
    checks.append(check('normalize_optional_configuration',default_ok,'Reviewed Normalize defaults are allowed without inventing an unlisted config file'))
    after=scan_inventory(root)==observed
    for a in expected:
        _,current=read_file(root,a['path'],a['size_bytes'],False)
        previous=next(x for x in records if x['artifact_id']==a['artifact_id'])
        after=after and current['sha256']==previous['sha256'] and current['size_bytes']==previous['size_bytes']
    checks.append(check('package_unchanged',after,'Package inventory and bytes did not change during validation'))
    return checks,effective,records,documents

def build_report(args):
    started=now();profile=load_json(args.runtime_profile)
    runtime=verify_runtime(profile,args.reference_root,args.installed_runtime)
    report={'schema_version':'1.0','scope':'runtime_reference_binding' if args.runtime_only else 'minilm_module_loader_static_configuration',
      'started_at':started,'runtime_profile_id':profile['profile_id'],'runtime_profile_status':profile['status'],
      'runtime_binding':runtime,'intake_approved':False,'production_promotion_permitted':False,
      'inference_performed':False,'candidate_classes_imported':False,'candidate_weights_loaded':False,
      'validator_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
      'configuration_bindings':{'runtime_profile_sha256':hashlib.sha256(pathlib.Path(args.runtime_profile).read_bytes()).hexdigest()},
      'limitations':['PASS covers only the named static checks against this DRAFT runtime baseline.','Full tokenizer semantics, first-load/inference compatibility, Ollama validation and complete model admission are outside this result.','Offline reference binding does not claim the deployment/runtime is installed on the build VM.','Recorded deployment source files and versions are not independently authenticated upstream package provenance.']}
    if args.runtime_only:
        report['outcome']=runtime['outcome'];report['finished_at']=now();return report
    if not args.inputs or not args.schema or not args.model_root:raise InvalidInput('Inputs, schema and model-root are required for model validation')
    data=load_json(args.inputs);schema=load_json(args.schema)
    selected=[x for x in data['model_inputs']['models'] if x['model_id']==args.model_id]
    if len(selected)!=1 or selected[0]['runtime_contract'].get('runtime')!='sentence-transformers':raise InvalidInput('Expected one approved MiniLM catalogue entry')
    report.update(model_id=args.model_id,model_inputs_status=data['model_inputs']['status'])
    report['configuration_bindings'].update(inputs_sha256=hashlib.sha256(pathlib.Path(args.inputs).read_bytes()).hexdigest(),schema_sha256=hashlib.sha256(pathlib.Path(args.schema).read_bytes()).hexdigest())
    if runtime['outcome']!='PASS':
        report.update(outcome='FAIL',checks=[],reason_codes=['runtime_reference_mismatch'])
    else:
        checks,effective,records,_=validate_model(args.model_root,selected[0],schema,profile)
        report.update(checks=checks,effective_configuration=effective,artifact_observations=records,
                      outcome='PASS' if all(x['outcome']=='PASS' for x in checks) else 'FAIL')
    report['finished_at']=now();return report

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-profile',type=pathlib.Path,required=True)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--reference-root',type=pathlib.Path)
    group.add_argument('--installed-runtime',action='store_true')
    parser.add_argument('--runtime-only',action='store_true')
    parser.add_argument('--inputs',type=pathlib.Path)
    parser.add_argument('--schema',type=pathlib.Path)
    parser.add_argument('--model-root',type=pathlib.Path)
    parser.add_argument('--model-id',default='all-minilm-l6-v2-hf')
    parser.add_argument('--output',type=pathlib.Path)
    args=parser.parse_args(argv);os.umask(0o077)
    try:
        report=build_report(args)
    except Exception as exc:
        report={'schema_version':'1.0','scope':'minilm_module_loader_static_configuration','outcome':'ERROR','error_type':type(exc).__name__,'message':str(exc)[:1500],'intake_approved':False,'production_promotion_permitted':False,'finished_at':now()}
    raw=json.dumps(report,indent=2,ensure_ascii=True)+'\n'
    if args.output:
        args.output.parent.mkdir(parents=True,exist_ok=True,mode=0o700);root_path(args.output.parent)
        with args.output.open('x') as stream:stream.write(raw)
        args.output.chmod(0o600)
    else:sys.stdout.write(raw)
    return {'PASS':0,'FAIL':1,'ERROR':2}[report['outcome']]

if __name__=='__main__':raise SystemExit(main())
