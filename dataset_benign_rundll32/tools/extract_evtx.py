"""Extract the rundll32 slice (Sysmon EID 1/3) from an EVTX file into normalized JSONL."""
import sys, json, re, mmap
import xml.etree.ElementTree as ET
from Evtx.Evtx import ChunkHeader

NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'
F1 = ["EventID","UtcTime","Computer","ProcessGuid","Image","OriginalFileName","CommandLine",
      "IntegrityLevel","ParentProcessGuid","ParentImage","ParentCommandLine"]
F3 = ["EventID","UtcTime","Computer","ProcessGuid","Image","Initiated","Protocol",
      "SourceIp","SourcePort","DestinationIp","DestinationPort","DestinationHostname"]

PAT = re.compile(b'[rR]\x00[uU]\x00[nN]\x00[dD]\x00[lL]\x00[lL]\x003\x002\x00')

def bn(p):
    return re.split(r'[\\/]', p)[-1].lower() if p else ''

def records(path):
    with open(path, 'rb') as fh:
        buf = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        off = 0x1000
        while off + 0x10000 <= len(buf):
            if buf[off:off+8] != b'ElfChnk\x00':
                break
            if PAT.search(buf[off:off+0x10000]):
                try:
                    ch = ChunkHeader(buf, off)
                    for rec in ch.records():
                        try:
                            yield rec.xml()
                        except Exception:
                            continue
                except Exception:
                    pass
            off += 0x10000
        buf.close()

def fields(xml):
    root = ET.fromstring(xml)
    sysn = root.find(NS+'System')
    out = {}
    if sysn is not None:
        eid = sysn.find(NS+'EventID')
        out['EventID'] = int(eid.text) if eid is not None and eid.text else None
        comp = sysn.find(NS+'Computer')
        out['Computer'] = comp.text if comp is not None else ''
    d = root.find(NS+'EventData')
    if d is not None:
        for el in d.findall(NS+'Data'):
            n = el.get('Name')
            if n:
                out[n] = el.text if el.text is not None else ''
    return out

def main():
    src, out_path = sys.argv[1], sys.argv[2]
    n_in = n_out = 0
    kept = {'eid1_rundll32': 0, 'eid1_child_of_rundll32': 0, 'eid3_rundll32': 0}
    with open(out_path, 'w', encoding='utf-8') as w:
        for xml in records(src):
            if 'rundll32' not in xml.lower():
                continue
            n_in += 1
            try:
                f = fields(xml)
            except Exception:
                continue
            eid = f.get('EventID')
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
    print(json.dumps({'source': src, 'out': out_path, 'xml_scanned': n_in,
                      'events_written': n_out, 'breakdown': kept}))

main()
