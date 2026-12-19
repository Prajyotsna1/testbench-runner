"""Portable, dependency-free execution engine. Run in a disposable Windows VM."""
import argparse, hashlib, json, os, platform, re, shutil, string, subprocess, tempfile, time, uuid
from pathlib import Path

def result(name,status,detail,kind='runtime',**extra):
    return dict(name=name,status=status,detail=str(detail),kind=kind,**extra)

def sha(path):
    with open(path,'rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()

def interpolate(value, variables):
    if not isinstance(value,str): raise ValueError('Expected a string')
    for k,v in variables.items(): value=value.replace('{'+k+'}',str(v))
    return value

def diskpart(script,scratch):
    file=Path(scratch)/'diskpart.txt'; file.write_text(script,encoding='ascii')
    p=subprocess.run(['diskpart','/s',str(file)],capture_output=True,text=True,errors='replace',timeout=120)
    if p.returncode: raise RuntimeError(p.stdout[-2000:]+p.stderr[-1000:])
    return p.stdout

class Pressure:
    def __init__(self,scratch,size):
        self.scratch=Path(scratch);self.size=int(size);self.image=self.scratch/'pressure.vhd';self.letter=None;self.marker=uuid.uuid4().hex;self.root=None;self.filler=None
    def create(self):
        if os.name!='nt':raise RuntimeError('Requires Windows and elevated privileges in a disposable VM')
        if not 128<=self.size<=512:raise ValueError('Disk must be 128–512 MiB')
        if shutil.disk_usage(self.scratch).free<(self.size+768)*1024*1024:raise RuntimeError('Insufficient free space for safe VHD creation')
        import ctypes
        mask=ctypes.windll.kernel32.GetLogicalDrives()
        self.letter=next((x for x in reversed(string.ascii_uppercase[5:]) if not (mask & (1 << (ord(x)-65)))),None)
        if not self.letter:raise RuntimeError('No unused drive letter')
        self.root=Path(self.letter+':\\')
        # Select only the unique newly created virtual disk, never a physical disk.
        diskpart(f'create vdisk file="{self.image}" maximum={self.size} type=fixed\nselect vdisk file="{self.image}"\nattach vdisk\ncreate partition primary\nformat fs=ntfs quick label=TestBench\nassign letter={self.letter}\nexit\n',self.scratch)
        # Verify the assigned letter belongs to our attached disk image before writing.
        quoted=str(self.image).replace("'","''")
        probe=subprocess.run(['powershell','-NoProfile','-NonInteractive','-Command',f"(Get-DiskImage -ImagePath '{quoted}' | Get-Disk | Get-Partition | Get-Volume).DriveLetter"],capture_output=True,text=True,timeout=30)
        if probe.returncode or self.letter not in [s.strip() for s in probe.stdout.splitlines()]:raise RuntimeError('Assigned volume identity could not be verified; refusing to write')
        (self.root/('testbench-'+self.marker)).write_text(self.marker)
        self.filler=self.root/('filler-'+self.marker+'.bin')
        block=os.urandom(1024*1024)
        with open(self.filler,'xb',buffering=0) as f:
            for _ in range(self.size+2):
                remaining=shutil.disk_usage(self.root).free
                if remaining<=1024*1024:break
                try:f.write(block[:min(len(block),remaining-512*1024)])
                except OSError:break
        free=shutil.disk_usage(self.root).free
        if free>2*1024*1024:raise RuntimeError('Failed to reach disk pressure threshold')
        return free
    def close(self):
        if os.name=='nt' and self.image.exists():
            try:
                diskpart(f'select vdisk file="{self.image}"\ndetach vdisk\nexit\n',self.scratch)
            except RuntimeError as e:
                if 'the virtual disk is already detached.' not in str(e).casefold():raise
            self.image.unlink()

def suggest(text):
    text=text.lower()
    for terms, advice in [
        (('partial file changed',),'Inspect persisted transfer offset versus staging length. Verify committed prefix and identity before rolling back any uncommitted tail. Add a partial-write regression.'),
        (('enospc','disk full','not enough space','incomplete write'),'Check cache and target volume free space. Preserve input, keep checkpoints consistent, and test short writes and cleanup.'),
        (('winfsp','drive did not become ready'),'Check WinFsp installation, a free drive letter, guest architecture and account access. Capture helper logs before retrying.'),
        (('timeout','timed out'),'Inspect startup and dependency logs; ensure isolation and required services. Reproduce before increasing the timeout.'),
        (('module not found','cannot find module','npm ci failed'),'Reproduce from the locked dependency manifest and verify Node version / missing native libraries.'),
        (('access denied','permission','eacces'),'Verify required permissions on a disposable account. Do not disable protections globally.')
    ]:
        if any(term in text for term in terms):return advice
    return 'Inspect the captured command output, reproduce with synthetic inputs, isolate the failing assertion and rerun after a minimal fix.'

def run_plan(plan,project,report_path):
    project=Path(project).resolve()
    report={'title':plan.get('title','Untitled test'),'platform':platform.platform(),'evidence':'actual-run','results':[],'started':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())}
    report['repository']=plan.get('repository','')
    try:report['commit']=subprocess.check_output(['git','-C',str(project),'rev-parse','HEAD'],text=True,stderr=subprocess.DEVNULL,timeout=10).strip()
    except Exception:pass
    report_path=Path(report_path).resolve(); report_path.parent.mkdir(parents=True,exist_ok=True)
    scratch=Path(tempfile.mkdtemp(prefix='testbench-run-')); fixture=scratch/'fixture.bin';fixture.write_bytes(os.urandom(8*1024*1024))
    variables={'project':project,'scratch':scratch,'fixture':fixture,'pressure':'__NO_PRESSURE_VOLUME__'}
    pressure=None;statuses={}
    try:
        for step in plan.get('steps',[])[:100]:
            start=time.monotonic(); name=step.get('name','Test'); typ=step.get('type','observe'); r=None
            try:
                prerequisite=next((required for required in step.get('requires',[]) if statuses.get(required)!='pass'),None)
                if prerequisite:
                    r=result(name,'blocked',f'Requires a passing result for {prerequisite}.')
                elif typ=='disk_pressure':
                    if not plan.get('disposable_vm'): r=result(name,'blocked','Enable disposable VM confirmation before attaching a VHD.')
                    elif pressure:r=result(name,'blocked','Only one pressure volume per run.')
                    elif os.name!='nt':r=result(name,'blocked','Windows VM required for actual VHD pressure.')
                    else:
                        pressure=Pressure(scratch,step.get('size_mb',256));free=pressure.create(); variables['pressure']=str(pressure.root)
                        try:
                            with open(pressure.root/('overflow-'+pressure.marker),'xb',buffering=0) as f:
                                f.write(fixture.read_bytes());os.fsync(f.fileno())
                        except OSError as e:
                            # 112 = ERROR_DISK_FULL, 39 = ERROR_HANDLE_DISK_FULL; errno 28 = ENOSPC.
                            if getattr(e,'winerror',None) not in (112,39) and e.errno!=28:raise
                            r=result(name,'pass',f'Isolated NTFS VHD has {free:,} free bytes; 8 MiB write failed with disk-full error. OS system drive untouched.','environment')
                        else:r=result(name,'fail','Expected write to fail, but it succeeded.','environment')
                elif typ in ('command','launch'):
                    if not plan.get('disposable_vm'):r=result(name,'blocked','Execution requires an isolated, disposable test machine confirmation.')
                    elif any('{pressure}' in str(x) for x in step.get('argv',[])) and variables['pressure'].startswith('__'):r=result(name,'blocked','Pressure volume not available.')
                    else:
                        argv=[interpolate(x,variables) for x in step.get('argv',[])]
                        if not argv or len(argv)>50:raise ValueError('Provide argv as a nonempty JSON array of strings.')
                        cwd=Path(interpolate(step.get('cwd','{project}'),variables)).resolve()
                        # Explicit argv, no implicit shell. Trusted commands only.
                        timeout=max(1,min(int(step.get('timeout',60)),900))
                        if typ=='launch':
                            proc=subprocess.Popen(argv,cwd=cwd,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                            try:
                                time.sleep(min(timeout,15))
                                r=result(name,'pass' if proc.poll() is None else 'fail',f'Process {proc.pid} '+('still running (does not prove GUI responsiveness)' if proc.poll() is None else f'exited {proc.returncode}'))
                            finally:
                                if proc.poll() is None:proc.terminate();proc.wait(timeout=15)
                        else:
                            log=scratch/'command.log'
                            with log.open('wb') as f:
                                proc=subprocess.run(argv,cwd=cwd,stdout=f,stderr=subprocess.STDOUT,timeout=timeout)
                            with log.open('rb') as f:
                                f.seek(max(0,log.stat().st_size-32000));out=f.read().decode('utf-8','replace')
                            r=result(name,'pass' if proc.returncode==int(step.get('expected_exit',0)) else 'fail',f'Exit {proc.returncode}; expected {step.get("expected_exit",0)}',log=out)
                            observed=re.findall(r'(?m)^(PASS|FAIL) (.+)$',out)
                            if observed:r['detail']+='; upstream output: '+str(sum(x[0]=='PASS' for x in observed))+' PASS, '+str(sum(x[0]=='FAIL' for x in observed))+' FAIL. Review full output.'
                elif typ=='hash':
                    a=Path(interpolate(step['source'],variables));b=Path(interpolate(step['target'],variables))
                    if not (a.is_file() and b.is_file()):r=result(name,'blocked','Both source and independently downloaded target must exist.')
                    else:
                        aa,bb=sha(a),sha(b);r=result(name,'pass' if aa==bb else 'fail',f'SHA-256 source: {aa}\nSHA-256 target: {bb}. Equal hashes prove bytes, not cloud provenance.')
                elif typ=='observe':r=result(name,'blocked',step.get('detail','Requires a manual observation or app-specific automated assertion.'))
                else:r=result(name,'blocked',f'Unknown test type: {typ}')
            except subprocess.TimeoutExpired:r=result(name,'fail','Test command timed out.')
            except Exception as e:r=result(name,'fail' if typ!='disk_pressure' else 'blocked',str(e))
            if r['status']=='fail':
                r['severity']='review'
                r['fix']=suggest(r['detail']+' '+r.get('log',''))
            statuses[name]=r['status']
            r['seconds']=round(time.monotonic()-start,2);report['results'].append(r)
            report_path.write_text(json.dumps(report,indent=2),encoding='utf-8')
    finally:
        try:
            if pressure:pressure.close()
            shutil.rmtree(scratch)
        except Exception as e:report['results'].append(result('Cleanup','fail',f'Cleanup needs attention: {scratch} — {e}'))
        report_path.write_text(json.dumps(report,indent=2),encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--plan',required=True);p.add_argument('--project',required=True);p.add_argument('--report',default='report.json');p.add_argument('--confirm-disposable',action='store_true');a=p.parse_args()
    plan=json.loads(Path(a.plan).read_text(encoding='utf-8-sig'))
    plan['disposable_vm']=bool(a.confirm_disposable)
    r=run_plan(plan,a.project,a.report)
    print(json.dumps(r,indent=2));raise SystemExit(1 if any(x['status']=='fail' for x in r['results']) else 0)
