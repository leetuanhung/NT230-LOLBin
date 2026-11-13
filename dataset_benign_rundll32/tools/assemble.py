import json, os, re, hashlib, shutil, glob, collections

OUT   = '/tmp/claude-1000/-home-m321-02-school-malware-project-lth/c1a7eda1-cf67-47ad-8943-a5053ff8eb35/scratchpad/out'
DL    = '/tmp/claude-1000/-home-m321-02-school-malware-project-lth/c1a7eda1-cf67-47ad-8943-a5053ff8eb35/scratchpad/dl'
DEST  = '/home/m321/02_school/malware/project_lth/dataset_benign_rundll32'
SOCZIP= '/home/m321/02_school/malware/project_lth/external/socbed-eval-acsac-2021/dataset.zip'
BASE_URL = 'https://github.com/NextronSystems/evtx-baseline/releases/download/v0.8.5/'

NEXTRON = {  # local jsonl -> (published name, archive, inner sysmon path)
 'nextron_win7-x86.jsonl':          ('nextron_win7-x86.jsonl','win7-x86.tgz','win7-x86/Microsoft-Windows-Sysmon%4Operational.evtx'),
 'nextron_win2022-evtx.jsonl':      ('nextron_win2022-standalone.jsonl','win2022-evtx.tgz','win2022-evtx/Microsoft-Windows-Sysmon%4Operational.evtx'),
 'nextron_Win2022-AD.jsonl':        ('nextron_win2022-ad.jsonl','win2022-ad.tgz','Win2022-AD/Microsoft-Windows-Sysmon%4Operational.evtx'),
 'nextron_Logs_Client.jsonl':       ('nextron_win10-client.jsonl','win10-client.tgz','Logs_Client/Microsoft-Windows-Sysmon%4Operational.evtx'),
 'nextron_Logs_Win11.jsonl':        ('nextron_win11-client.jsonl','win11-client.tgz','Logs_Win11/Microsoft-Windows-Sysmon%4Operational.evtx'),
 'nextron_win2022-azure.jsonl':     ('nextron_win2022-azure.jsonl','win2022-0-20348-azure.tgz','win2022-0-20348-azure/Microsoft-Windows-Sysmon%4Operational.evtx'),
 'nextron_win11-client-2023.jsonl': ('nextron_win11-client-2023.jsonl','win11-client-2023.tgz','Logs_Win11_2023/Microsoft-Windows-Sysmon%4Operational.evtx'),
}

def sha256(p):
    h = hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()

def bn(p): return re.split(r'[\\/]', p)[-1].lower() if p else ''

def stats(path):
    s = {'events':0,'eid1_rundll32':0,'eid1_child_of_rundll32':0,'eid3_rundll32':0}
    cls, hosts, parents = set(), set(), collections.Counter()
    for line in open(path, encoding='utf-8'):
        d = json.loads(line); s['events'] += 1
        hosts.add(d.get('Computer',''))
        if d['EventID'] == 3:
            s['eid3_rundll32'] += 1
        elif bn(d.get('Image','')) == 'rundll32.exe':
            s['eid1_rundll32'] += 1; cls.add(d.get('CommandLine','')); parents[bn(d.get('ParentImage',''))] += 1
        else:
            s['eid1_child_of_rundll32'] += 1
    s['distinct_commandlines'] = len(cls)
    s['hosts'] = sorted(h for h in hosts if h)
    s['parents'] = dict(parents)
    return s

os.makedirs(os.path.join(DEST,'logs'), exist_ok=True)
files = []
arch_hash = {}

for src, (name, arch, inner) in sorted(NEXTRON.items()):
    sp = os.path.join(OUT, src)
    if not os.path.exists(sp): continue
    dp = os.path.join(DEST,'logs',name)
    shutil.copyfile(sp, dp)
    ap = os.path.join(DL, arch)
    arch_hash.setdefault(arch, {'sha256': sha256(ap), 'bytes': os.path.getsize(ap)})
    e = {'file':'logs/'+name,'source_dataset':'nextron-evtx-baseline-v0.8.5',
         'upstream_url': BASE_URL+arch,'upstream_archive':arch,
         'upstream_archive_sha256':arch_hash[arch]['sha256'],
         'upstream_archive_bytes':arch_hash[arch]['bytes'],
         'upstream_member':inner,'label':'benign'}
    e.update(stats(dp)); files.append(e)

soc = sha256(SOCZIP); socb = os.path.getsize(SOCZIP)
for sp in sorted(glob.glob(os.path.join(OUT,'socbed_*.jsonl'))):
    name = os.path.basename(sp)
    m = re.match(r'socbed_(host\d_\w+)_it(\d+)\.jsonl', name)
    dp = os.path.join(DEST,'logs',name)
    shutil.copyfile(sp, dp)
    e = {'file':'logs/'+name,'source_dataset':'socbed-eval-acsac-2021',
         'upstream_url':'https://github.com/fkie-cad/socbed-eval-acsac-2021',
         'upstream_archive':'dataset.zip','upstream_archive_sha256':soc,
         'upstream_archive_bytes':socb,
         'upstream_member': f'{m.group(1)}/winlogbeat_{m.group(2)}.jsonl',
         'simulation_iteration': int(m.group(2)),'label':'benign'}
    e.update(stats(dp)); files.append(e)

tot = collections.Counter()
for f in files:
    for k in ('events','eid1_rundll32','eid1_child_of_rundll32','eid3_rundll32'):
        tot[k] += f[k]

manifest = {
 'dataset':'benign_rundll32_sysmon',
 'purpose':'Benign Sysmon EID 1/3 telemetry of rundll32.exe (ATT&CK T1218.011) for false-positive measurement of rules R1/R2',
 'built_utc': __import__('datetime').datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ'),
 'label_scope':'per-file; every event in this dataset is benign by construction of its source',
 'record_schema':{
   'eid1':["EventID","UtcTime","Computer","ProcessGuid","Image","OriginalFileName","CommandLine","IntegrityLevel","ParentProcessGuid","ParentImage","ParentCommandLine"],
   'eid3':["EventID","UtcTime","Computer","ProcessGuid","Image","Initiated","Protocol","SourceIp","SourcePort","DestinationIp","DestinationPort","DestinationHostname"]},
 'selection_rule':'Sysmon EID 1 where Image basename == rundll32.exe; Sysmon EID 1 where ParentImage basename == rundll32.exe; Sysmon EID 3 where Image basename == rundll32.exe',
 'totals':dict(tot) | {'files':len(files)},
 'files':files,
}
with open(os.path.join(DEST,'manifest.json'),'w',encoding='utf-8') as w:
    json.dump(manifest,w,indent=1,ensure_ascii=False); w.write('\n')
print(json.dumps(manifest['totals'],indent=1))
