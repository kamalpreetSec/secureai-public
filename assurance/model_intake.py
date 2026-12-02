"""Collect static model-intake evidence. DRAFT: local synthetic validation only.

No model download, import, unpickling, inference, promotion or signing occurs here.
The scanner adapters establish completion; acceptance criteria remain in Rego.
"""
import argparse
import copy
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import resource
import selectors
import signal
import stat
import subprocess
import sys
import time

class IntakeError(RuntimeError):
    pass

def utcnow():
    return dt.datetime.now(dt.timezone.utc).isoformat()

def json_bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=True) + '\n').encode()

def write_json(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(json_bytes(value))
    path.chmod(0o600)

def sha256_file(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(4194304), b''):
            result.update(chunk)
    return result.hexdigest()

def load_json(path):
    def unique(items):
        value = {}
        for key, item in items:
            if key in value:
                raise IntakeError('Duplicate JSON key: ' + key)
            value[key] = item
        return value
    return json.loads(path.read_bytes(), object_pairs_hook=unique,
                      parse_constant=lambda x: (_ for _ in ()).throw(IntakeError('Nonfinite JSON number')))

def safe_relative(value):
    if not isinstance(value, str) or not value or value.startswith('/'):
        raise IntakeError('Invalid relative path')
    if any(ord(c) < 32 or ord(c) == 127 for c in value) or chr(92) in value or ':' in value:
        raise IntakeError('Unsafe path characters')
    if any(part in ('', '.', '..') for part in value.split('/')):
        raise IntakeError('Unsafe path component')
    return pathlib.PurePosixPath(value)

def reject_linked_ancestors(path):
    absolute = pathlib.Path(os.path.abspath(path))
    for item in [absolute] + list(absolute.parents):
        if item.is_symlink():
            raise IntakeError('Symlink path is forbidden: ' + str(item))
    return absolute

def inventory(root):
    root = reject_linked_ancestors(root)
    if not root.is_dir():
        raise IntakeError('Input must be an existing directory')
    files = set()
    for base, dirs, names in os.walk(root, followlinks=False):
        for name in sorted(dirs + names):
            path = pathlib.Path(base) / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                raise IntakeError('Only directories and regular files are allowed')
            if stat.S_ISREG(info.st_mode):
                if info.st_nlink != 1:
                    raise IntakeError('Hardlinked input is forbidden')
                relative = path.relative_to(root).as_posix()
                safe_relative(relative)
                files.add(relative)
    return files

def validate_catalog(model):
    ids, paths = set(), set()
    for item in model['artifacts']:
        safe_relative(item['path'])
        if item['path'] in paths or item['artifact_id'] in ids:
            raise IntakeError('Duplicate expected artifact ID/path')
        if re.fullmatch(r'[a-z0-9][a-z0-9_.-]{0,127}', item['artifact_id']) is None:
            raise IntakeError('Invalid artifact ID')
        if re.fullmatch(r'[0-9a-f]{64}', item['sha256']) is None:
            raise IntakeError('Invalid expected SHA-256')
        if type(item['size_bytes']) is not int or item['size_bytes'] <= 0:
            raise IntakeError('Invalid expected size')
        ids.add(item['artifact_id']); paths.add(item['path'])
    if not paths:
        raise IntakeError('Empty expected artifact list')
    return paths

def copy_quarantine(source, target, model):
    """Copy with directory-FD traversal and O_NOFOLLOW; never mutate source files."""
    expected = validate_catalog(model)
    observed = inventory(source)
    if observed != expected:
        raise IntakeError('Inventory mismatch: missing=%s extra=%s' %
                          (sorted(expected - observed), sorted(observed - expected)))
    target.mkdir(mode=0o700)
    source_fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for artifact in model['artifacts']:
            parts = list(safe_relative(artifact['path']).parts)
            parent_fd = os.dup(source_fd)
            try:
                for part in parts[:-1]:
                    child_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
                    os.close(parent_fd); parent_fd = child_fd
                descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
                with os.fdopen(descriptor, 'rb') as stream:
                    before = os.fstat(stream.fileno())
                    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                        raise IntakeError('Input changed to a nonregular/linked file')
                    if before.st_size != artifact['size_bytes']:
                        raise IntakeError('Input size mismatch: ' + artifact['artifact_id'])
                    dest = target.joinpath(*parts)
                    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    total, digest = 0, hashlib.sha256()
                    with dest.open('xb') as out:
                        while True:
                            chunk = stream.read(4194304)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > artifact['size_bytes']:
                                raise IntakeError('Input grew during copy')
                            digest.update(chunk); out.write(chunk)
                    after = os.fstat(stream.fileno())
                    if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                        raise IntakeError('Input changed during copy')
                    if total != artifact['size_bytes'] or digest.hexdigest() != artifact['sha256']:
                        raise IntakeError('Input digest mismatch: ' + artifact['artifact_id'])
                    dest.chmod(0o400)
            finally:
                os.close(parent_fd)
    finally:
        os.close(source_fd)
    if inventory(source) != expected or inventory(target) != expected:
        raise IntakeError('Inventory changed during copy')
    return expected

def detect_format(path, max_support=2097152):
    size = path.stat().st_size
    with path.open('rb') as stream:
        header = stream.read(8)
    if header[:4] == b'GGUF':
        return 'gguf'
    if len(header) == 8:
        length = int.from_bytes(header, 'little')
        if 2 <= length <= min(size - 8, 16777216):
            with path.open('rb') as stream:
                stream.seek(8); raw = stream.read(length)
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict) and any(isinstance(v, dict) and {'dtype','shape','data_offsets'} <= v.keys() for v in obj.values()):
                    return 'safetensors'
            except (ValueError, UnicodeDecodeError):
                pass
    if size > max_support:
        return None
    try:
        text = path.read_bytes().decode('utf-8')
    except UnicodeDecodeError:
        return None
    try:
        json.loads(text)
        return 'json'
    except ValueError:
        if '\x00' in text:
            return None
        return 'markdown' if path.suffix.lower() == '.md' else 'text'

def tree_sha256(root):
    entries = []
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d != '__pycache__')
        for name in sorted(dirs + files):
            path = pathlib.Path(base) / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                entries.append([relative, 'symlink', os.readlink(path)])
            elif path.is_file() and path.suffix != '.pyc':
                entries.append([relative, 'file', sha256_file(path)])
    return hashlib.sha256(json.dumps(sorted(entries), separators=(',', ':')).encode()).hexdigest()

def verify_tools(profile):
    records = {}
    for name, tool in profile['tools'].items():
        path = pathlib.Path(tool['executable'])
        record = {'executable_sha256': sha256_file(path), 'expected_executable_sha256': tool['executable_sha256']}
        record['verified'] = record['executable_sha256'] == tool['executable_sha256']
        if 'installation_root' in tool:
            record['installation_tree_sha256'] = tree_sha256(pathlib.Path(tool['installation_root']))
            record['verified'] = record['verified'] and record['installation_tree_sha256'] == tool['installation_tree_sha256']
        records[name] = record
    return records

def clean_environment(profile, name):
    executable = pathlib.Path(profile['tools'][name]['executable'])
    env = {'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','HOME':'/nonexistent','PYTHONDONTWRITEBYTECODE':'1',
           'PROMPTFOO_DISABLE_TELEMETRY':'1','NO_ANALYTICS':'1','CI':'1','OPENBLAS_NUM_THREADS':'1','OMP_NUM_THREADS':'1',
           'XDG_CACHE_HOME':'/nonexistent','XDG_CONFIG_HOME':'/nonexistent'}
    if name == 'clamav':
        prefix = pathlib.Path(profile['tools'][name]['installation_root'])
        env.update(LD_LIBRARY_PATH=str(prefix/'lib64'), CVD_CERTS_DIR=profile['tools'][name]['certificate_directory'])
    return env

def bounded_run(command, cwd, env, limits):
    """Drain bounded pipes; kill the entire process group on time/output limits."""
    def restrict():
        resource.setrlimit(resource.RLIMIT_CPU, (limits['cpu_seconds'], limits['cpu_seconds']))
        resource.setrlimit(resource.RLIMIT_AS, (limits['address_space_bytes'], limits['address_space_bytes']))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NOFILE, (256, 256))
    started = time.monotonic(); chunks = {'stdout': bytearray(), 'stderr': bytearray()}; reason = None
    try:
        process = subprocess.Popen(command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   start_new_session=True, preexec_fn=restrict)
    except OSError as exc:
        return {'command':command,'exit_code':None,'stdout':'','stderr':str(exc),'execution_error':'spawn_failed'}
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ, 'stdout')
        selector.register(process.stderr, selectors.EVENT_READ, 'stderr')
        while selector.get_map():
            if time.monotonic() - started > limits['wall_seconds']:
                reason = 'wall_timeout'; break
            for key, _ in selector.select(timeout=0.1):
                data = os.read(key.fileobj.fileno(), 65536)
                if not data:
                    selector.unregister(key.fileobj); continue
                remaining = limits['output_bytes'] - sum(len(v) for v in chunks.values())
                chunks[key.data].extend(data[:max(0, remaining)])
                if len(data) > remaining:
                    reason = 'output_limit'; break
            if reason:
                break
        if reason:
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
        try: process.wait(timeout=max(1, limits['wall_seconds'] - (time.monotonic() - started)))
        except subprocess.TimeoutExpired:
            reason = 'wall_timeout'
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            process.wait()
    process.stdout.close(); process.stderr.close()
    return {'command':command,'exit_code':process.returncode, 'stdout':chunks['stdout'].decode('utf-8','replace'),
            'stderr':chunks['stderr'].decode('utf-8','replace'),'execution_error':reason,'duration_seconds':round(time.monotonic()-started,3)}

NAMESPACE_WRAPPER = r"""
import os,sys,subprocess
root=sys.argv[1]
subprocess.run(['/usr/bin/mount','--bind',root,root],check=True)
subprocess.run(['/usr/bin/mount','-o','remount,bind,ro,nosuid,nodev,noexec',root],check=True)
args=['/usr/bin/setpriv','--bounding-set=-all','--inh-caps=-all','--ambient-caps=-all','--no-new-privs']+sys.argv[2:]
os.execv(args[0],args)
"""

def isolated_run(command, profile, name, inputs, cwd):
    full = ['/usr/bin/unshare','--user','--map-root-user','--net','--mount','--propagation','private',
            '/usr/bin/python3.11','-B','-c',NAMESPACE_WRAPPER,str(inputs)] + command
    record = bounded_run(full, str(cwd), clean_environment(profile, name), profile['limits'])
    record['scanner_command'] = command
    return record

def modelaudit_result(record, expected_path, expected_format):
    result = {'state':'error','reason_codes':[], 'issues':[], 'native_result':None}
    if record.get('execution_error') or record['exit_code'] not in (0, 1):
        result['reason_codes'].append('scanner_execution_error')
    try:
        native = json.loads(record['stdout']); result['native_result'] = native
        if not isinstance(native, dict):
            raise ValueError('Expected object')
    except (ValueError, TypeError):
        result['reason_codes'].append('invalid_scanner_json'); return result
    result['issues'] = native.get('issues', [])
    encoded = json.dumps(native).lower()
    incomplete = any(marker in encoded for marker in ['"analysis_incomplete": true', '"scan_outcome": "inconclusive"', '"scanner_reported_failure": true'])
    if incomplete or native.get('success') is not True:
        result['reason_codes'].append('scanner_incomplete')
    assets = native.get('assets', [])
    covered = [a for a in assets if isinstance(a, dict) and a.get('path') == expected_path]
    if native.get('files_scanned') != 1 or len(covered) != 1:
        result['reason_codes'].append('missing_file_coverage')
    if expected_format in ('gguf', 'safetensors'):
        if not covered or covered[0].get('type') != expected_format or expected_format not in native.get('scanner_names', []):
            result['reason_codes'].append('required_format_scanner_missing')
    elif not native.get('scanner_names') or set(native.get('scanner_names', [])) <= {'unknown', 'size_check'}:
        result['reason_codes'].append('unsupported_scanner_coverage')
    if not isinstance(result['issues'], list):
        result['reason_codes'].append('invalid_scanner_findings'); result['issues'] = []
    if not result['reason_codes']:
        result['state'] = 'complete'
    return result

def clamav_result(record, expected_path):
    result = {'state':'error','reason_codes':[], 'detections':[]}
    text = record['stdout'] + record['stderr']
    if record.get('execution_error') or record['exit_code'] not in (0, 1):
        result['reason_codes'].append('scanner_execution_error')
    if 'Heuristics.Limits.Exceeded' in text or re.search(r'(?:timed?\s*out|time limit|skipp|cannot|can.t|ERROR)',text,re.I):
        result['reason_codes'].append('scanner_incomplete')
    if not re.search(r'^Scanned files:\s+1\s*$', text, re.M):
        result['reason_codes'].append('missing_file_coverage')
    prefix = expected_path + ': '
    for line in record['stdout'].splitlines():
        if line.startswith(prefix) and line.endswith(' FOUND'):
            result['detections'].append(line[len(prefix):-6])
    if record['exit_code'] == 0 and prefix + 'OK' not in text:
        result['reason_codes'].append('missing_clean_file_result')
    if record['exit_code'] == 1 and not result['detections']:
        result['reason_codes'].append('missing_detection_result')
    if not result['reason_codes']:
        result['state'] = 'complete'
    return result

def validate_schema(document, schema):
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError as exc:
        raise IntakeError('JSON Schema validator unavailable; policy evaluation blocked') from exc
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(document)

def conftest_decision(record):
    if record.get('execution_error') or record['exit_code'] not in (0, 1):
        return 'ERROR', ['policy_execution_error']
    try:
        rows = json.loads(record['stdout'])
        if not isinstance(rows, list) or len(rows) != 1:
            raise ValueError('Expected one evaluated evidence document')
        row = rows[0]
        if row.get('namespace') != 'main' or type(row.get('successes')) is not int:
            raise ValueError('Invalid policy result shape')
        failures = row.get('failures', [])
        if not isinstance(failures, list) or row.get('warnings') or row.get('exceptions') or row.get('skipped'):
            raise ValueError('Incomplete or exceptional policy evaluation')
        if failures:
            if record['exit_code'] != 1:
                raise ValueError('Failure/exit disagreement')
            codes = sorted({f.get('metadata', {}).get('code','policy_denied') for f in failures})
            return 'FAIL', codes
        if record['exit_code'] != 0 or row['successes'] < 1:
            raise ValueError('No successful policy evaluation')
        return 'PASS', []
    except (ValueError, TypeError, AttributeError):
        return 'ERROR', ['invalid_policy_result']


def database_metadata(profile):
    tool = profile['tools']['clamav']; root = pathlib.Path(tool['database_directory'])
    update = load_json(pathlib.Path(tool['database_update_record']))
    files = []
    for item in update.get('database_files', []):
        name = item['name']
        if name.endswith(('.cvd', '.cld', '.sign')):
            safe_relative(name)
            path = root / name
            observed = sha256_file(path)
            if path.stat().st_size != item['size_bytes'] or observed != item['sha256']:
                raise IntakeError('ClamAV database changed since verified update')
            files.append({'name':name,'sha256':observed,'size_bytes':path.stat().st_size})
    expected = {item['name'] for item in files}
    actual = {p.name for p in root.iterdir() if p.is_file() and p.name != 'freshclam.dat'}
    if actual != expected or not {'main.cvd','daily.cvd','bytecode.cvd'} <= expected or update.get('status') != 'UPDATED':
        raise IntakeError('Unexpected/incomplete ClamAV database inventory')
    with (root/'daily.cvd').open('rb') as stream:
        header = stream.read(512).decode('ascii').strip().rstrip(chr(0))
    fields = header.split(':')
    if len(fields) != 9 or fields[0] != 'ClamAV-VDB':
        raise IntakeError('Invalid daily database header')
    timestamp = dt.datetime.fromtimestamp(int(fields[8]), dt.timezone.utc)
    age = (dt.datetime.now(dt.timezone.utc) - timestamp).total_seconds()
    return {'files':files,'database_version':'daily:' + fields[2], 'database_timestamp':timestamp.isoformat(),
            'freshness_outcome':'PASS' if 0 <= age <= profile['limits']['clamav_database_max_age_hours']*3600 else 'FAIL',
            'age_seconds':age,'update_record_sha256':sha256_file(pathlib.Path(tool['database_update_record']))}

def isolation_probe(profile, inputs, run):
    code = r"""
import pathlib,errno,socket,resource,json,sys
p=pathlib.Path(sys.argv[1]).parent/'.secureai-readonly-probe'
try:
 with p.open('xb') as f:f.write(b'forbidden')
 raise RuntimeError('Writable fixture mount')
except OSError as e:
 if e.errno!=errno.EROFS:raise
s=pathlib.Path('/proc/self/status').read_text()
if 'CapEff:\t0000000000000000' not in s or 'NoNewPrivs:\t1' not in s:raise RuntimeError('Privilege probe failed')
if {name for _,name in socket.if_nameindex()}!={'lo'}:raise RuntimeError('Network probe failed')
print(json.dumps({'read_only_inputs_verified':True,'network_namespace_verified':True,'capabilities_dropped':True,'no_new_privileges':True,'cpu_limit':resource.getrlimit(resource.RLIMIT_CPU)[0],'address_space_limit':resource.getrlimit(resource.RLIMIT_AS)[0]}))
"""
    first = next(p for p in sorted(inputs.rglob('*')) if p.is_file())
    result = isolated_run(['/usr/bin/python3.11','-B','-c',code,str(first)],profile,'modelaudit',inputs,run)
    if result['exit_code'] != 0 or result['execution_error']:
        raise IntakeError('Isolation probe failed: ' + result['stderr'][-1000:])
    observed = json.loads(result['stdout'])
    if observed['cpu_limit'] != profile['limits']['cpu_seconds'] or observed['address_space_limit'] != profile['limits']['address_space_bytes']:
        raise IntakeError('Resource-limit probe failed')
    return {'probe':result,'observed':observed,'full_filesystem_sandbox':False,
            'isolation_outcome':'INCONCLUSIVE',
            'limitation':'Host filesystem remains visible to scanners. Synthetic files only; credential-excluding filesystem containment is required before real model inspection.'}

def collect(inputs_path, schema_path, profile_path, policy_dir, model_id, source, run_id, source_commit):
    """Produce synthetic evidence; source acquisition and real admission are disabled."""
    profile = load_json(profile_path); catalogue = load_json(inputs_path); schema = load_json(schema_path)
    if profile.get('status') != 'DRAFT' or profile['isolation'].get('pipeline_admission_enabled') is not False:
        raise IntakeError('This collector supports DRAFT synthetic validation only')
    if re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}',run_id) is None:
        raise IntakeError('Unsafe run ID')
    if re.fullmatch(r'[0-9a-f]{40}',source_commit) is None:
        raise IntakeError('Invalid source commit')
    model = next((m for m in catalogue['model_inputs']['models'] if m['model_id']==model_id),None)
    if model is None:
        raise IntakeError('Unknown model ID')
    if pathlib.Path(source).is_symlink():
        raise IntakeError('Source root cannot be a symlink')
    root = reject_linked_ancestors(profile['quarantine_root'])
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    if root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
        raise IntakeError('Quarantine root must be owned by this account and mode 0700')
    run = root/run_id; run.mkdir(mode=0o700)
    if pathlib.Path(source).resolve() == run or run.is_relative_to(pathlib.Path(source).resolve()):
        raise IntakeError('Quarantine must not be inside source directory')
    started = utcnow(); evidence=[]
    def emit(evidence_id,kind,relative,value,description):
        path = run/relative; write_json(path,value)
        item={'evidence_id':evidence_id,'kind':kind,'path':relative,'sha256':sha256_file(path),'description':description}
        evidence.append(item);return evidence_id
    # All later processing uses these configuration snapshots, not mutable caller paths.
    write_json(run/'configuration/model-inputs.json',catalogue)
    write_json(run/'configuration/report-schema.json',schema)
    toolchain_id=emit('toolchain','toolchain_manifest','evidence/toolchain.json',profile,'Exact parsed execution profile snapshot')
    policy_files={p.name:p.read_text() for p in sorted(policy_dir.glob('*.rego')) if not p.name.endswith('_test.rego')}
    if not policy_files:
        raise IntakeError('No policy source')
    for name,contents in policy_files.items():
        path=run/'policy'/name;path.parent.mkdir(mode=0o700,exist_ok=True);path.write_text(contents);path.chmod(0o600)
    emit('policy','rego_policy_bundle','evidence/rego-policy-bundle.json',policy_files,'Exact production Rego sources; test-only overrides excluded')
    copy_quarantine(source,run/'inputs',model)
    verification=verify_tools(profile)
    if not all(v['verified'] for v in verification.values()):
        raise IntakeError('Installed tool identity mismatch')
    db=database_metadata(profile)
    if db['freshness_outcome']!='PASS':
        raise IntakeError('ClamAV signature database is stale or future-dated')
    isolation=isolation_probe(profile,run/'inputs',run)
    inspection_id=emit('inspection','inspection_profile','evidence/inspection.json',{'profile':profile['isolation'],'limits':profile['limits'],'observation':isolation,'tool_verification':verification},'Observed isolation and tool identity checks; incomplete filesystem containment is explicit')
    source_id=emit('source','source_metadata','evidence/source.json',{'source':model['source'],'acquisition_performed':False,'source_authentication_verified':False,'note':'Local synthetic fixtures are not authenticated upstream acquisition evidence.'},'Expected source identity plus explicit absence of real acquisition evidence')
    artifacts=[]; formats=[]
    for item in model['artifacts']:
        path=run/'inputs'/item['path'];actual_hash=sha256_file(path);size=path.stat().st_size
        detected=detect_format(path,profile['limits']['supporting_file_bytes'])
        artifacts.append({'artifact_id':item['artifact_id'],'path':item['path'],'role':item['role'],'expected_sha256':item['sha256'],'observed_sha256':actual_hash,'expected_size_bytes':item['size_bytes'],'observed_size_bytes':size,'identity_outcome':'PASS' if actual_hash==item['sha256'] and size==item['size_bytes'] else 'FAIL','detected_format':detected,'coverage':[]})
        formats.append({'artifact_id':item['artifact_id'],'expected_format':item['expected_format'],'detected_format':detected})
    inventory_id=emit('inventory','artifact_inventory','evidence/inventory.json',{'artifacts':copy.deepcopy(artifacts),'execution_kind':'synthetic_validation'},'Observed hashes and sizes of private quarantine copies')
    format_id=emit('formats','format_validation','evidence/formats.json',formats,'Content-derived formats; full model structure is inspected by ModelAudit')
    license_items=[a for a in artifacts if a['role'] in ('license_evidence','model_card_and_license_evidence')]
    license_observations=[]
    for item in license_items:
        path=run/'inputs'/item['path']
        if path.stat().st_size>profile['limits']['supporting_file_bytes']:continue
        text=path.read_text(errors='replace')
        apache=bool(re.search(r'(?im)^license:\s*apache-2\.0\s*$',text) or re.search(r'Apache License\s+Version 2\.0',text))
        license_observations.append({'artifact_id':item['artifact_id'],'sha256':item['observed_sha256'],'declared_spdx':'Apache-2.0' if apache else None})
    declared='Apache-2.0' if license_observations and all(x['declared_spdx']=='Apache-2.0' for x in license_observations) else None
    license_id=emit('license','license','evidence/license.json',license_observations,'License declaration observation; permitted licenses remain in Rego')
    # Hash agreement alone does not validate the runtime/manifest loader contract.
    loader_ok=False
    if model['source']['kind']=='huggingface':
        module=next((a for a in artifacts if a['path']=='modules.json'),None)
        loader_ok=False
        if module:
            obj=load_json(run/'inputs'/module['path']);allowed=set(model.get('runtime_contract',{}).get('allowed_module_types',[]))
            loader_ok=isinstance(obj,list) and bool(obj) and all(isinstance(x,dict) and x.get('type') in allowed and (x.get('path')=='' or str(safe_relative(x.get('path')))==x.get('path')) for x in obj)
        for item in artifacts:
            if item['detected_format']=='json':
                obj=load_json(run/'inputs'/item['path'])
                if '"auto_map"' in json.dumps(obj):loader_ok=False
    loader_observation={'module_allowlist_checks_passed':loader_ok,'complete_loader_contract_verified':False}
    loader_ok=False
    findings=[]; raw={}; tool_records=[]
    for name in ('modelaudit','clamav'):
        entries=[];codes=[]
        for artifact in artifacts:
            path=run/'inputs'/artifact['path']; limits=profile['limits']; tool=profile['tools'][name]
            if name=='modelaudit':
                command=[tool['executable'],'scan','--format','json','--no-triage','--no-whitelist','--no-cache','--timeout',str(limits['modelaudit_timeout_seconds']),'--max-size',limits['modelaudit_max_size'],str(path)]
            else:
                command=[tool['executable'],'--database',tool['database_directory'],'--cvdcertsdir',tool['certificate_directory'],'--official-db-only=yes','--disable-cache','--alert-exceeds-max','--fail-if-cvd-older-than='+str(max(1,limits['clamav_database_max_age_hours']//24)),'--max-filesize='+limits['clamav_max_filesize'],'--max-scansize='+limits['clamav_max_scansize'],'--max-scantime='+str(limits['clamav_max_scantime_ms']),str(path)]
            record=isolated_run(command,profile,name,run/'inputs',run)
            observed=modelaudit_result(record,str(path),artifact['detected_format']) if name=='modelaudit' else clamav_result(record,str(path))
            coverage={'tool':name,'state':observed['state'],'reason_codes':observed['reason_codes'],'evidence_ids':[name]}
            artifact['coverage'].append(coverage);codes.append(record['exit_code'])
            entries.append({'artifact_id':artifact['artifact_id'],'execution':record,'observation':observed})
            for issue in observed.get('issues',[]):
                if not isinstance(issue,dict):continue
                findings.append({'finding_id':name+'-'+str(len(findings)+1),'tool':name,'artifact_ids':[artifact['artifact_id']],'severity':issue.get('severity'),'rule_id':issue.get('rule_code'),'malware_detected':False,'summary':str(issue.get('message','Scanner finding'))[:2048] or 'Scanner finding','evidence_ids':[name]})
            for signature in observed.get('detections',[]):
                findings.append({'finding_id':name+'-'+str(len(findings)+1),'tool':name,'artifact_ids':[artifact['artifact_id']],'severity':None,'rule_id':signature[:256],'malware_detected':not signature.startswith('Heuristics.Limits.Exceeded'),'summary':signature[:2048],'evidence_ids':[name]})
        raw[name]={'tool':name,'version':profile['tools'][name]['version'],'entries':entries}
        if name=='clamav':raw[name]['database']=db
        emit(name,name+'_report','evidence/'+name+'.json',raw[name],'Collector envelope containing original per-file scanner stdout/stderr and execution status; not a native aggregate scanner report')
        complete=all(a['coverage'][-1]['state']=='complete' for a in artifacts)
        tool_records.append({'tool':name,'version':profile['tools'][name]['version'],'execution_state':'complete' if complete else 'partial','exit_code':(1 if 1 in codes else 0) if complete else 2,'toolchain_sha256':sha256_file(run/'evidence/toolchain.json'),'evidence_ids':[name],'signature_database':{'database_version':db['database_version'],'database_timestamp':db['database_timestamp'],'freshness_outcome':db['freshness_outcome'],'database_manifest_sha256':hashlib.sha256(json_bytes(db)).hexdigest()} if name=='clamav' else None})
    # Verify exact input/tool/database bytes again after all subprocesses finish.
    after_tools=verify_tools(profile)
    unchanged=after_tools==verification and database_metadata(profile)['files']==db['files']
    unchanged=unchanged and all(sha256_file(run/'inputs'/a['path'])==a['observed_sha256'] for a in artifacts)
    check_specs=[('source_identity',False,[source_id],'source_acquisition_not_verified'),('artifact_inventory',True,[inventory_id],None),('digest_and_size_verification',all(a['identity_outcome']=='PASS' for a in artifacts),[inventory_id],'artifact_identity_mismatch'),('package_allowlist',True,[inventory_id],None),('format_validation',all(a['detected_format']==e['expected_format'] for a,e in zip(artifacts,model['artifacts'])),[format_id],'format_mismatch'),('license_evidence',declared is not None,[license_id],'license_not_identified'),('loader_configuration',loader_ok,[format_id],'loader_contract_not_verified'),('modelaudit_security_scan',tool_records[0]['execution_state']=='complete',['modelaudit'],'incomplete_scanner_coverage'),('clamav_malware_scan',tool_records[1]['execution_state']=='complete',['clamav'],'incomplete_scanner_coverage'),('inspection_isolation',False,[inspection_id],'filesystem_containment_incomplete'),('toolchain_validation',unchanged,[inspection_id,toolchain_id],'evidence_changed_during_scan')]
    checks=[{'check_id':name,'outcome':'PASS' if ok else 'INCONCLUSIVE','evidence_ids':refs,'reason_codes':[] if ok else [reason],'summary':'Observed prerequisite completed' if ok else reason.replace('_',' ')} for name,ok,refs,reason in check_specs]
    report={'schema_version':'1.0','report_type':'secureai-static-model-intake-evidence','execution_kind':'synthetic_validation','run_id':run_id,'source_commit':source_commit,'started_at':started,'finished_at':utcnow(),'model_id':model_id,'source':{'kind':model['source']['kind'],'repository':model['source']['repository'],'immutable_identity':('sha256:'+model['source']['immutable_manifest_sha256']) if model['source']['kind']=='ollama' else model['source']['immutable_revision'],'source_verification_outcome':'INCONCLUSIVE'},'configuration':{'inputs_sha256':sha256_file(run/'configuration/model-inputs.json'),'report_schema_sha256':sha256_file(run/'configuration/report-schema.json'),'rego_bundle_sha256':sha256_file(run/'evidence/rego-policy-bundle.json'),'toolchain_manifest_sha256':sha256_file(run/'evidence/toolchain.json')},'artifacts':artifacts,'license':{'declared_spdx':declared,'decision':'PASS' if declared else 'INCONCLUSIVE','evidence_ids':[license_id]},'tools':tool_records,'checks':checks,'findings':findings,'inspection':{'isolation_outcome':'INCONCLUSIVE','inference_performed':False,'unpickling_performed':False,'remote_model_code_executed':False,'network_enabled_during_inspection':False,'sensitive_credentials_present':True,'resource_limits_verified':True,'read_only_inputs_verified':True,'evidence_ids':[inspection_id]},'evidence':evidence,'limitations':['Synthetic collector validation cannot authorize real intake.','Source commit is the base revision; uncommitted source/configuration bytes are bound separately by evidence digests.','Source acquisition/authentication has not been performed.','Full loader-contract validation remains incomplete; partial module checks cannot authorize loading.','Filesystem containment does not exclude all host files; sensitive credentials are conservatively treated as potentially accessible.','Supporting-file ModelAudit coverage may be unsupported and must block admission.']}
    write_json(run/'intake-evidence.json',report)
    return run, report, schema

def evaluate(run, report, schema, profile):
    """Validate evidence and referenced bytes before invoking the policy engine."""
    for item in report['evidence']:
        path=run.joinpath(*safe_relative(item['path']).parts)
        reject_linked_ancestors(path)
        if sha256_file(path)!=item['sha256']:raise IntakeError('Evidence digest mismatch')
    schema=load_json(run/'configuration/report-schema.json')
    profile=load_json(run/'evidence/toolchain.json')
    validate_schema(report,schema)
    policy_bundle=load_json(run/'evidence/rego-policy-bundle.json')
    if {p.name:p.read_text() for p in (run/'policy').glob('*.rego')}!=policy_bundle:
        raise IntakeError('Rego source changed after binding')
    if sha256_file(run/'configuration/model-inputs.json')!=report['configuration']['inputs_sha256'] or sha256_file(run/'configuration/report-schema.json')!=report['configuration']['report_schema_sha256']:
        raise IntakeError('Configuration changed after binding')
    if load_json(run/'intake-evidence.json')!=report:
        raise IntakeError('Policy input changed after collection')
    executable=profile['tools']['conftest']['executable']
    if sha256_file(pathlib.Path(executable))!=profile['tools']['conftest']['executable_sha256']:
        raise IntakeError('Conftest identity changed')
    command=[executable,'test',str(run/'intake-evidence.json'),'--policy',str(run/'policy'),'--namespace','main','--data',str(run/'configuration/model-inputs.json'),'--output','json']
    record=bounded_run(command,str(run),clean_environment(profile,'conftest'),profile['limits'])
    if load_json(run/'intake-evidence.json')!=report:
        raise IntakeError('Policy input changed during evaluation')
    write_json(run/'conftest.json',record)
    outcome,reasons=conftest_decision(record)
    # Synthetic results may never receive approval, even if a broken policy says PASS.
    if report['execution_kind']=='synthetic_validation' and outcome=='PASS':
        outcome,reasons='ERROR',['synthetic_approval_forbidden']
    final=copy.deepcopy(report);final['report_type']='secureai-static-model-intake'
    final['decision']={'outcome':outcome,'reason_codes':reasons,'evaluated_policy_id':'secureai-model-intake-v1','approval_scope':'none','production_promotion_permitted':False}
    final['evidence'].append({'evidence_id':'conftest','kind':'conftest_result','path':'conftest.json','sha256':sha256_file(run/'conftest.json'),'description':'Actual Conftest command, exit code and native output'})
    validate_schema(final,schema);write_json(run/'report.json',final)
    return final

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs',type=pathlib.Path,required=True)
    parser.add_argument('--schema',type=pathlib.Path,required=True)
    parser.add_argument('--toolchain',type=pathlib.Path,required=True)
    parser.add_argument('--policy',type=pathlib.Path,required=True)
    parser.add_argument('--model-id',required=True)
    parser.add_argument('--source-dir',type=pathlib.Path,required=True)
    parser.add_argument('--run-id',required=True)
    parser.add_argument('--source-commit',required=True)
    args=parser.parse_args(argv);os.umask(0o077)
    try:
        # Check validator availability before creating a quarantine run or executing scanners.
        validate_schema({}, {'type':'object'})
        run,report,schema=collect(args.inputs,args.schema,args.toolchain,args.policy,args.model_id,args.source_dir,args.run_id,args.source_commit)
        final=evaluate(run,report,schema,load_json(args.toolchain))
        print(json.dumps({'report':str(run/'report.json'),'outcome':final['decision']['outcome']}))
        return 0 if final['decision']['outcome']=='PASS' else (1 if final['decision']['outcome']=='FAIL' else 2)
    except Exception as exc:
        print(json.dumps({'outcome':'ERROR','error':type(exc).__name__,'message':str(exc)[:2000]}),file=sys.stderr)
        return 2

if __name__=='__main__':
    raise SystemExit(main())
