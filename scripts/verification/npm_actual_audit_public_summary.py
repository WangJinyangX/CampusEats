"""Public diagnostic only for the actual original admin/client npm raw audit.
No new scan, no install, no security decision, no arbitrary paths or raw output.
Read only fixed lock/BOM/audit and public package.json for exact affected nodes.
"""
import argparse,base64,json,os,re,stat,sys
from pathlib import Path
from urllib.parse import unquote,urlsplit
NAME=re.compile(r'(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+')
VERSION=re.compile(r'[0-9][0-9A-Za-z_.+-]*')
LOC=re.compile(r'(?:tooling/fast-glob-compat/)?(?:node_modules/(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+)(?:/node_modules/(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+)*')
GHSA=re.compile(r'/advisories/(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})')
SEVERITIES=('info','low','moderate','high','critical')
SCHEMA='campuseats-npm-actual-audit-public-summary-v1'
def need(x):
    if not x:raise ValueError('invalid-public-audit-projection')
def strict(b):
    def pairs(items):
        d={}
        for k,v in items:need(k not in d);d[k]=v
        return d
    return json.loads(b,object_pairs_hook=pairs,parse_constant=lambda _:need(False))
def public_name(n):return type(n)is str and NAME.fullmatch(n) and not n.startswith(('campuseats-','@campuseats/')) and all(x not in ('.','..') for x in n.split('/'))
def public_version(v):return type(v)is str and VERSION.fullmatch(v) and len(v)<=100
def ordinary_path(root,rel,limit):
    need(isinstance(root,Path) and root.is_absolute() and root.resolve(strict=True)==root)
    pieces=rel.split('/');need(all(x and x not in ('.','..') and '\\' not in x and ':' not in x for x in pieces));p=root
    for part in pieces[:-1]:
        p=p/part;s=p.lstat();need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode) and not getattr(s,'st_file_attributes',0)&0x400)
    p=p/pieces[-1];s=p.lstat();need(stat.S_ISREG(s.st_mode) and not getattr(s,'st_file_attributes',0)&0x400 and s.st_size<=limit)
    key=lambda v:(v.st_dev,v.st_ino,v.st_size,v.st_mode,v.st_mtime_ns)
    with p.open('rb') as f:
        a=os.fstat(f.fileno());b=f.read(s.st_size+1);z=os.fstat(f.fileno())
    need(len(b)==s.st_size and key(s)==key(a)==key(z)==key(p.lstat()));return strict(b)
def coord_for_lock(loc,row):
    if not isinstance(loc,str) or not LOC.fullmatch(loc) or any(x in ('.','..') for x in loc.split('/')) or not isinstance(row,dict) or row.get('link'):return None
    n=row.get('name',loc.split('node_modules/')[-1]);v=row.get('version')
    if not public_name(n) or not public_version(v):return None
    u=urlsplit(row.get('resolved',''));fname=n.split('/')[-1]+'-'+v+'.tgz'
    if (u.scheme,u.netloc,u.path,u.query,u.fragment)!=('https','registry.npmjs.org','/'+n+'/-/'+fname,'',''):return None
    sri=row.get('integrity','')
    if not isinstance(sri,str) or not sri.startswith('sha512-'):return None
    try:
        d=base64.b64decode(sri[7:],validate=True)
        if len(d)!=64 or base64.b64encode(d).decode()!=sri[7:]:return None
    except Exception:return None
    return n,v
def bom_public_coordinates(bom):
    need(bom.get('bomFormat')=='CycloneDX' and isinstance(bom.get('components'),list));coords=set()
    for c in bom['components']:
        p=c.get('purl','') if isinstance(c,dict) else ''
        if not isinstance(p,str):continue
        z=re.fullmatch(r'pkg:npm/([^?#+]+)@([^?#+]+)(?:[?#].*)?',p)
        if not z:continue
        n,v=unquote(z[1]),unquote(z[2]);cn=c.get('name');g=c.get('group')
        if public_name(n) and public_version(v) and c.get('version')==v and (cn==n or isinstance(g,str) and isinstance(cn,str) and g+'/'+cn==n):coords.add((n,v))
    return coords
def project(scope,revision,raw_exit,lock,bom,audit,installed):
    need(scope in ('admin','client') and re.fullmatch('[a-f0-9]{40}',revision) and type(raw_exit)is int and -255<=raw_exit<=255)
    need(lock.get('lockfileVersion')==3 and isinstance(lock.get('packages'),dict) and audit.get('auditReportVersion')==2 and not audit.get('error'))
    rows=lock['packages'];bc=bom_public_coordinates(bom);public={k:v for k,row in rows.items() if (v:=coord_for_lock(k,row)) in bc};names={n for n,v in public.values()}
    vuln=audit.get('vulnerabilities');counts=audit.get('metadata',{}).get('vulnerabilities');need(isinstance(vuln,dict) and isinstance(counts,dict) and all(type(counts.get(k))is int and 0<=counts[k]<=100000 for k in (*SEVERITIES,'total')) and sum(counts[k] for k in SEVERITIES)==counts['total']==len(vuln))
    need(len(vuln)<=1000);affected=[];unknown_nodes=unknown_via=unknown_findings=0;seen_counts={k:0 for k in SEVERITIES}
    for key,entry in sorted(vuln.items()):
        if not isinstance(entry,dict) or entry.get('severity') not in SEVERITIES:unknown_findings+=1;continue
        sev=entry['severity'];seen_counts[sev]+=1
        if not public_name(key) or entry.get('name')!=key or key not in names:unknown_findings+=1;continue
        nodes=entry.get('nodes');via=entry.get('via');need(isinstance(nodes,list) and len(nodes)<=2000 and isinstance(via,list) and len(via)<=2000)
        matched={};seen=set()
        for loc in nodes:
            if not isinstance(loc,str) or loc in seen or loc not in public or public[loc][0]!=key:unknown_nodes+=1;continue
            seen.add(loc);expected=public[loc]
            # Only existing public official-lock + SBOM matched node receives a package.json read.
            try:actual=installed(loc)
            except Exception:unknown_nodes+=1;continue
            if actual!=expected:unknown_nodes+=1;continue
            matched[expected]=matched.get(expected,0)+1
        if not matched:unknown_findings+=1;continue
        direct=[];meta=[]
        for a in via:
            if isinstance(a,str):
                if public_name(a) and a in names:meta.append(a)
                else:unknown_via+=1
                continue
            if not isinstance(a,dict):unknown_via+=1;continue
            name=a.get('name');dep=a.get('dependency');aid=a.get('source');level=a.get('severity');u=urlsplit(a.get('url','')) if isinstance(a.get('url'),str) else None
            if not public_name(name) or name not in names or dep!=name or type(aid)is not int or not 0<aid<2**53 or level not in SEVERITIES or u is None:unknown_via+=1;continue
            gh=GHSA.fullmatch(u.path) if u.scheme=='https' and u.netloc=='github.com' and not u.query and not u.fragment else None
            npm_id=(u.scheme=='https' and u.netloc=='www.npmjs.com' and re.fullmatch(r'/advisories/[0-9]+',u.path) and not u.query and not u.fragment)
            if not gh and not npm_id:unknown_via+=1;continue
            direct.append({'publicPackage':name,'officialAdvisoryNumericID':aid,'githubAdvisoryID':gh[1] if gh else None,'severity':level})
        for (name,version),count in sorted(matched.items()):affected.append({'package':name,'version':version,'severity':sev,'actualInstalledNodesMatched':count,'publicDirectAdvisories':direct,'publicMetaViaPackages':sorted(set(meta))})
    complete=not(unknown_nodes or unknown_via or unknown_findings) and all(seen_counts[k]==counts[k] for k in SEVERITIES)
    return {'schema':SCHEMA,'scope':scope,'revision':revision,'actualRawAuditExit':raw_exit,'actualOriginalSeverityCounts':{k:counts[k] for k in (*SEVERITIES,'total')},'affectedPublicInstalledCoordinates':affected,'unknownAffectedNodeCount':unknown_nodes,'unknownViaCount':unknown_via,'unknownFindingCount':unknown_findings,'projectionAvailable':True,'projectionComplete':complete,'originalGateUnchanged':True,'noRawPathsMessagesOrPrivateValues':True,'notRiskAcceptance':True}
def main():
    a=argparse.ArgumentParser();a.add_argument('--scope',required=True,choices=['admin','client']);a.add_argument('--revision',required=True);a.add_argument('--raw-exit',required=True,type=int);a=a.parse_args();e=os.environ
    need(e.get('GITHUB_ACTIONS')=='true' and e.get('RUNNER_ENVIRONMENT')=='github-hosted' and e.get('RUNNER_OS')=='Linux' and e.get('GITHUB_REPOSITORY')=='WangJinyangX/CampusEats' and e.get('GITHUB_JOB')=='verify' and a.revision==e.get('GITHUB_SHA'))
    w=Path(e['GITHUB_WORKSPACE']).resolve(strict=True);need(Path.cwd().resolve(strict=True)==w);prefix='frontend/'+a.scope;out='.local/security/resolved/'+a.scope
    def install(loc):
        # The checked public lock and actual SBOM authorize only this exact installed metadata read.
        need(LOC.fullmatch(loc) and not (a.scope=='admin' and loc.startswith('tooling/')));o=ordinary_path(w,prefix+'/'+loc+'/package.json',512*1024);return o.get('name'),o.get('version')
    result=project(a.scope,a.revision,a.raw_exit,ordinary_path(w,prefix+'/package-lock.json',2*1024**2),ordinary_path(w,out+'-installed.cdx.json',4*1024**2),ordinary_path(w,out+'-advisories.json',4*1024**2),install)
    print(json.dumps(result,sort_keys=True,separators=(',',':')))
if __name__=='__main__':
    try:main()
    except Exception:
        # Diagnostics never grant acceptance or change the caller's original audit failure.
        print(json.dumps({'schema':SCHEMA,'projectionAvailable':False,'originalGateUnchanged':True,'notRiskAcceptance':True},sort_keys=True,separators=(',',':')))
