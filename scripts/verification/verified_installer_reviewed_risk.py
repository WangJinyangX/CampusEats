"""Classify only the exact reviewed, physically verified npm installer-helper risk.
The original audit has run, written its unchanged raw pages/result and returned 1.
Reuse only generic strict raw-evidence readers, never the stock npm policy or decision.
"""
import base64,hashlib,json,os,re,sys
from pathlib import Path
from urllib.parse import quote
from stock_public_role import bounded,strict,load_pages,scan_pages,result_roster,safe_member
POLICY_SHA256='b0668af1dce7111a6b642c0c93bcea379bdf4093bee9eb9a32b59ef9b7460ee9'
LOCK_SHA256='3513531b435d808ab09a2f9bd125535405b0fbfa2debdb10ec48205f9ec9e1d7'
LOCK_CRLF_SHA256='1c8447e39fad7a89c86b7c7ef50c54dca3912063da26cb582ef717d3462cf538'
ROOT_SHA256='abd47693f379ad2b20add89fe98e2bdf18048f4b2313f57c0284303ba44cb6cb'
TARGET=('node_modules/glob','glob','14.0.9')
IDS={'GHSA-ph72-6qx5-m2gq','GHSA-w4g8-mp59-hhc3'}
HEX=re.compile('[a-f0-9]{64}')
def need(ok):
    if not ok: raise ValueError('verified-installer-reviewed-risk-mismatch')
def sha(b):return hashlib.sha256(b).hexdigest()
def reviewed_policy(raw):
    need(sha(raw)==POLICY_SHA256);p=strict(raw)
    need(p['schema']=='campuseats-verified-installer-glob-reviewed-risk-r1' and p['scope']=='github-hosted-verify-locked-build-helper-only' and p['lockSha256']==LOCK_SHA256 and p['rootPackageSha256']==ROOT_SHA256 and p['physicalPaths']==113 and p['uniqueCoordinates']==112 and (p['affectedPhysicalPath'],p['affectedName'],p['affectedVersion'])==TARGET and set(p['exactAdvisoryModified'])==IDS and p['originalAuditRawExit']==1 and p['originalRawAdvisoryPairs']==2 and p['noOtherRolesOrFindingsAccepted'] is True)
    return p
def verify_role(lock_raw,root_raw,receipt,bom,source,policy):
    need(sha(lock_raw) in (LOCK_SHA256,LOCK_CRLF_SHA256) and sha(lock_raw.replace(b'\r\n',b'\n'))==LOCK_SHA256 and sha(root_raw.replace(b'\r\n',b'\n'))==ROOT_SHA256)
    lock=strict(lock_raw);rows=lock['packages'];need(lock['lockfileVersion']==3 and receipt['mode']=='tool' and receipt['lockSha256']==LOCK_SHA256 and receipt['rawLockSha256']==sha(lock_raw) and set(receipt['packages'])==set(rows)-{''} and len(receipt['packages'])==113)
    expected_parents={loc:{'version':row['version'],'globRange':row['dependencies']['glob']} for loc,row in rows.items() if 'glob' in row.get('dependencies',{})};need(expected_parents==policy['exactParents'])
    need(bom['bomFormat']=='CycloneDX' and bom['specVersion']=='1.6' and bom['metadata']['component']=={'type':'application','name':'campuseats-verified-package-tool','version':source} and len(bom['components'])==113)
    paths={};coords=set()
    for comp in bom['components']:
        props=comp['properties'];need(type(props)is list and len(props)==2 and {x['name'] for x in props}=={'campuseats:physical-path','campuseats:physical-tree-sha256'})
        props={x['name']:x['value'] for x in props};loc=props['campuseats:physical-path'];need(loc in receipt['packages'] and loc not in paths)
        row=rows[loc];actual=receipt['packages'][loc];name=row.get('name',loc.split('node_modules/')[-1]);ver=row['version'];sri=row['integrity'];need(sri.startswith('sha512-'));digest=base64.b64decode(sri[7:],validate=True).hex()
        need(len(digest)==128 and comp['type']=='library' and (comp['name'],comp['version'])==(name,ver) and comp['purl']=='pkg:npm/'+quote(name,safe='/')+'@'+quote(ver,safe='') and comp['bom-ref']=='urn:campuseats:npm-install:'+loc and comp['hashes']==[{'alg':'SHA-512','content':digest}] and (actual['name'],actual['version'],actual['archiveSha512'])==(name,ver,digest) and type(actual['files'])is int and actual['files']>0 and HEX.fullmatch(actual['treeSha256']) and props['campuseats:physical-tree-sha256']==actual['treeSha256'])
        paths[loc]=(name,ver,digest);coords.add((name,ver))
    need(set(paths)==set(rows)-{''} and len(coords)==112 and [k for k,v in paths.items() if v[:2]==TARGET[1:]]==[TARGET[0]] and paths[TARGET[0]][2]==policy['affectedArchiveSha512'])
    return sorted(coords)
def decide(raw_exit,coords,found,affected,policy):
    need(type(raw_exit)is int and raw_exit==1 and len(coords)==112 and affected==1 and found=={('glob','14.0.9',a):m for a,m in policy['exactAdvisoryModified'].items()})
    return {'scope':policy['scope'],'riskAccepted':True,'rawScannerExit':1,'rawAdvisoryPairs':2,'acceptedRiskPairs':2,'affectedPackageVersions':1,'physicalPath':TARGET[0],'package':TARGET[1],'version':TARGET[2],'advisoryIDs':sorted(IDS),'reviewedAtUtc':policy['reviewedAtUtc'],'policySHA256':POLICY_SHA256,'originalRawReportsUnchanged':True,'otherAuditGatesUnchanged':True,'notProductRuntimeRisk':True,'notRawZero':True}
def main():
    need(sys.argv[1:]==['1']);env=os.environ;source=env.get('GITHUB_SHA','');need(env.get('GITHUB_ACTIONS')=='true' and env.get('RUNNER_ENVIRONMENT')=='github-hosted' and env.get('RUNNER_OS')=='Linux' and env.get('GITHUB_REPOSITORY')=='WangJinyangX/CampusEats' and env.get('GITHUB_JOB')=='verify' and re.fullmatch('[a-f0-9]{40}',source) and re.fullmatch('[0-9]+',env.get('GITHUB_RUN_ID','')) and re.fullmatch('[0-9]+',env.get('GITHUB_RUN_ATTEMPT','')))
    workspace=Path(env['GITHUB_WORKSPACE']).resolve(strict=True);need(Path.cwd().resolve(strict=True)==workspace)
    def read(name,limit=2*1024**2):return bounded(safe_member(workspace,name),limit)
    policy=reviewed_policy(read('scripts/verification/verified-installer-glob-reviewed-risk-r1.json',16384))
    path='.local/security/resolved/';bom_raw=read(path+'verified-installer.cdx.json');receipt=strict(read(path+'verified-installer-materialized.json'))
    coords=verify_role(read('scripts/node-verified-install/package-lock.json'),read('scripts/node-verified-install/package.json'),receipt,strict(bom_raw),source,policy)
    audit=workspace/path/'verified-installer-advisories';found,pages=scan_pages(coords,load_pages(audit));affected=result_roster(bounded(audit/'result.json',2*1024**2),coords,found,source,sha(bom_raw))
    result=decide(1,coords,found,affected,policy);result.update({'schema':'campuseats-verified-installer-glob-reviewed-risk-decision-r1','sourceSha':source,'runId':env['GITHUB_RUN_ID'],'runAttempt':env['GITHUB_RUN_ATTEMPT'],'actualPhysicalPathsMatched':113,'actualCoordinatesMatched':112,'actualRawPageCount':pages,'actualBOMSHA256':sha(bom_raw),'actualCurrentLockSHA256':LOCK_SHA256})
    print(json.dumps(result,sort_keys=True,separators=(',',':')))
if __name__=='__main__':
    try:main()
    except Exception:
        print('Verified installer review did not exactly match; original advisory gate remains blocking.',file=sys.stderr);raise SystemExit(1)
