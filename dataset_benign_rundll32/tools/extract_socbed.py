"""Extract the rundll32 slice (Sysmon EID 1/3) from SOCBED winlogbeat JSONL into normalized JSONL."""
import sys, json, re, os

F1 = ["EventID","UtcTime","Computer","ProcessGuid","Image","OriginalFileName","CommandLine",
      "IntegrityLevel","ParentProcessGuid","ParentImage","ParentCommandLine"]
F3 = ["EventID","UtcTime","Computer","ProcessGuid","Image","Initiated","Protocol",
      "SourceIp","SourcePort","DestinationIp","DestinationPort","DestinationHostname"]

def bn(p):
    return re.split(r'[\\/]', p)[-1].lower() if p else ''

def parse_message(msg):
    f = {}
    for ln in msg.split('\n')[1:]:
        if ': ' in ln:
            k, v = ln.split(': ', 1)
            f[k.strip()] = v.strip()
        elif ln.endswith(':'):
            f[ln[:-1].strip()] = ''
    return f

def main():
    src, out_path = sys.argv[1], sys.argv[2]
    kept = {'eid1_rundll32': 0, 'eid1_child_of_rundll32': 0, 'eid3_rundll32': 0}
    n_out = 0
    with open(out_path, 'w', encoding='utf-8') as w:
        for line in open(src, encoding='utf-8', errors='replace'):
            if 'rundll32' not in line.lower():
                continue
            try:
                d = json.loads(line)
            except Exception:
                continue
            ev = d.get('event', {})
            if ev.get('provider') != 'Microsoft-Windows-Sysmon':
                continue
            eid = ev.get('code')
            f = parse_message(d.get('message', ''))
            f['EventID'] = eid
            f['Computer'] = d.get('winlog', {}).get('computer_name') or d.get('agent', {}).get('hostname', '')
            img, pimg = bn(f.get('Image', '')), bn(f.get('ParentImage', ''))
            if eid == 1 and img == 'rundll32.exe':
                k, schema = 'eid1_rundll32', F1
            elif eid == 1 and pimg == 'rundll32.exe':
                k, schema = 'eid1_child_of_rundll32', F1
            elif eid == 3 and img == 'rundll32.exe':
                k, schema = 'eid3_rundll32', F3
            else:
                continue
            kept[k] += 1
            n_out += 1
            w.write(json.dumps({x: f.get(x, '') for x in schema}, ensure_ascii=False) + '\n')
    print(json.dumps({'source': os.path.basename(src), 'out': os.path.basename(out_path),
                      'events_written': n_out, 'breakdown': kept}))

main()
