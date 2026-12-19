"""Run target code only on disposable standard GitHub-hosted workers."""
from __future__ import annotations
import json,os,platform,re,shutil,subprocess,sys,tempfile,time,urllib.request
from pathlib import Path
import engine as q
from runner.run_plan import run_plan,suggest
BASE=Path(__file__).resolve().parent
def executable(name):
    return shutil.which(name+".cmd" if os.name=="nt" and name in ("npm","npx") else name) or shutil.which(name)
def run_command(name,args,cwd,timeout=300,env=None):
    start=time.monotonic()
    try:
        with tempfile.TemporaryFile() as log:
            p=subprocess.run(args,cwd=cwd,env=env,stdout=log,stderr=subprocess.STDOUT,timeout=timeout)
            log.seek(max(0,log.tell()-18000));text=log.read().decode("utf-8","replace")
        result=q.check(name,"pass" if p.returncode==0 else "fail",f"Exit {p.returncode}; {time.monotonic()-start:.1f} seconds.","Executed test",log=text)
        if p.returncode:result["fix"]=suggest(text)
        return result
    except subprocess.TimeoutExpired:return q.check(name,"blocked","Execution timed out; no completed assertion.","Runner")
    except OSError as e:return q.check(name,"blocked",str(e),"Runner")

def run_web_project(root,pkg,tags,results):
    """Probe a real local dev server in the disposable runner; no production data."""
    directory=root/Path(pkg["path"]).parent
    npm=executable("npm")
    if not npm:return False
    scripts=pkg["scripts"];deps=pkg["deps"]
    script="dev" if "dev" in scripts else "start" if "start" in scripts else None
    if not script:return False
    if "electron" in deps or "electron" in scripts.get(script,"").lower():return False
    recognized=any(x in deps for x in ("vite","next","react-scripts","astro","nuxt","@sveltejs/kit","express","@remix-run/dev","@angular/core"))
    if not recognized:return False
    env={**os.environ,"PORT":"4173","HOST":"127.0.0.1","BROWSER":"none","CI":"true"}
    if script=="start" and "build" in scripts:
        result=run_command("Application build",[npm,"run","build"],directory,600,env);results.append(result)
        if result["status"]!="pass":return False
    args=[npm,"run",script]
    if "vite" in deps:args+=["--","--host","127.0.0.1","--port","4173","--strictPort"]
    elif "next" in deps:args+=["--","-H","127.0.0.1","-p","4173"]
    with tempfile.TemporaryFile() as log:
        p=subprocess.Popen(args,cwd=directory,env=env,stdout=log,stderr=subprocess.STDOUT,start_new_session=os.name!="nt")
        url=None
        try:
            for _ in range(40):
                if p.poll() is not None:break
                for port in (4173,5173,3000,8080,4321,4200):
                    u=f"http://127.0.0.1:{port}/"
                    try:
                        with urllib.request.urlopen(u,timeout=.6) as r:
                            if r.status<400:url=u;break
                    except Exception:pass
                if url:break
                time.sleep(1.5)
            if not url:
                log.seek(max(0,log.tell()-10000));results.append(q.check("Start built web app","blocked","No supported local port responded. Application may need a database, environment variables or a different startup command.","Runner",log=log.read().decode("utf-8","replace")));return False
            results.append(q.check("Start built web app","pass",f"Dev server responded at {url}. Disposable runner, no production credentials.","Runner"))
            results.extend(q.web_checks(url,tags,local_origin=q.origin(url)))
            return True
        finally:
            if p.poll() is None:
                if os.name=="nt":subprocess.run(["taskkill","/PID",str(p.pid),"/T","/F"],capture_output=True,timeout=15)
                else:
                    import signal
                    try:os.killpg(p.pid,signal.SIGTERM)
                    except ProcessLookupError:pass
                try:p.wait(timeout=10)
                except subprocess.TimeoutExpired:p.kill()
def generic(root,info,tags):
    results=[];executed=False;web=False
    npm=executable("npm")
    for pkg in info["packages"][:3]:
        dirname=root/Path(pkg["path"]).parent
        scripts=pkg["scripts"]
        if not npm:continue
        if not any(s in scripts for s in ("test","test:e2e","test:unit","dev","start","build")):continue
        install=[npm,"ci","--no-audit","--no-fund"] if (dirname/"package-lock.json").exists() else [npm,"install","--no-audit","--no-fund"]
        installed=run_command("Install dependencies · "+pkg["path"],install,dirname,600);results.append(installed)
        if installed["status"]!="pass":continue
        for script in ("test","test:unit","test:e2e"):
            if script not in scripts or re.search(r"no test specified|exit 1\s*$",scripts[script]):continue
            if re.search(r"--watch(?:\s|$)|watchAll(?:\s|$)",scripts[script]):continue
            env={**os.environ,"CI":"true"}
            rr=run_command("Existing "+script+" · "+pkg["path"],[npm,"run",script],dirname,420,env);results.append(rr);executed=True
        if not web:
            try:web=run_web_project(root,pkg,tags,results)
            except Exception as e:results.append(q.check("Web startup","blocked",str(e),"Runner"))
    names=info["manifests"]
    py=any(Path(p).name in ("requirements.txt","pyproject.toml") for p in names)
    if py and any(x.endswith(".py") for x in info["tests"]):
        env={**os.environ,"CI":"true"}
        req=root/"requirements.txt"
        if req.is_file():results.append(run_command("Python dependencies",[sys.executable,"-m","pip","install","-r",str(req)],root,420,env))
        if (root/"pyproject.toml").is_file():results.append(run_command("Install Python project",[sys.executable,"-m","pip","install","-e","."],root,420,env))
        installed=run_command("Python test tooling",[sys.executable,"-m","pip","install","pytest"],root,180,env);results.append(installed)
        if installed["status"]=="pass":results.append(run_command("Python test suite",[sys.executable,"-m","pytest","-q"],root,420,env));executed=True
    for suffix,program,args in (("go.mod","go",["test","./..."]),("Cargo.toml","cargo",["test","--locked"]),(".sln","dotnet",["test","--nologo"]),("Package.swift","swift",["test"])):
        candidates=[x for x in names if x.endswith(suffix)]
        if candidates and executable(program):
            directory=root/Path(candidates[0]).parent
            argv=[executable(program),*args]
            if program=="dotnet":argv.insert(2,str(root/candidates[0]))
            if program=="cargo" and not (directory/"Cargo.lock").exists():argv.remove("--locked")
            results.append(run_command(program+" test suite",argv,directory,480));executed=True
    if not executed:results.append(q.check("Existing functional test suites","blocked","No runnable supported test command discovered, or installation failed.","Coverage"))
    if not web:
        results+=q.unresolved_goals(tags)
        results.append(q.check("End-to-end acceptance","blocked","No supported web startup or application-specific native UI assertions. Existing test command results are not proof of complete end-to-end behavior.","Coverage"))
    return results
def execute(ref,commit,tags,outfile):
    if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("This engine executes arbitrary public repo code only on a disposable GitHub-hosted runner.")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",ref) or not re.fullmatch(r"[0-9a-f]{40}",commit):raise ValueError("Invalid target.")
    out=Path(outfile).resolve();out.parent.mkdir(parents=True,exist_ok=True)
    report={"repository":ref,"commit":commit,"platform":platform.platform(),"results":[]}
    try:
        with tempfile.TemporaryDirectory(prefix="tb-target-") as tmp:
            root=Path(tmp)/"app";actual=q.clone_repo(ref,root,commit)
            if actual!=commit:raise RuntimeError("Commit mismatch")
            info=q.inspect_repo(root)
            if ref.lower()=="samsaturn007-git/floppy" and (root/"Windows"/"app").exists() and os.name=="nt":
                # Reviewed app-specific adapter, no guessing by repository name alone.
                adapter=root/".testbench";adapter.mkdir()
                for p in (BASE/"runner").iterdir():
                    if p.suffix in (".cjs",".ps1"):shutil.copyfile(p,adapter/p.name)
                os.environ["FLOPPY_PROJECT"]=str(root)
                plan=json.loads((BASE/"runner"/"floppy.json").read_text());plan["commit"]=commit;plan["disposable_vm"]=True
                raw=run_plan(plan,root,Path(tmp)/"floppy-report.json")
                report["results"]=raw["results"]
                report["results"].append(q.check("Windows release scope","warning","Installer checks exercise the pinned public Windows preview release; source tests use the requested commit. They are not necessarily the same build.","Coverage"))
            else:report["results"]=generic(root,info,tags)
    except Exception as e:report["results"].append(q.check("Isolated run","blocked",str(e),"Runner"))
    out.write_text(json.dumps(report,indent=2),encoding="utf-8")
    return report
if __name__=="__main__":
    tags=[t for t in os.environ.get("TB_TAGS","").split(",") if t in q.FEATURES]
    execute(os.environ["TB_TARGET"],os.environ["TB_COMMIT"],tags,"artifacts/report.json")
