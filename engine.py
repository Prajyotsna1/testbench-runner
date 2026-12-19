"""Automatic QA: ordinary text -> bounded checks -> evidence. No paid APIs."""
from __future__ import annotations
import base64, hashlib, html, io, ipaddress, json, os, platform, re, shutil, socket, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request, zipfile
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

BASE = Path(__file__).resolve().parent
MAX_BODY = 1_500_000
AGENT = "TestBench/2.0 (read-only quality assurance)"
DANGEROUS = re.compile(r"(?:^|[/_?&=.-])(delete|remove|logout|signout|unsubscribe|purchase|checkout|pay|destroy|reset|revoke|transfer|confirm|submit|download)(?:$|[/_?&=.-])", re.I)
ASSET = re.compile(r"\.(exe|msi|msix|dmg|apk|deb|rpm|appimage|zip|tar\.gz)(?:$|\?)", re.I)
def check(name,status,detail,kind="Runtime",**extra):
    return {"name":str(name),"status":status,"detail":str(detail)[:5000],"kind":kind,**extra}
def repo_ref(value):
    p=urllib.parse.urlsplit(value)
    if p.scheme!="https" or p.netloc.lower()!="github.com":return None
    m=re.fullmatch(r"/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?",p.path)
    if m and not p.query and not p.fragment and all(x not in (".","..") for x in m.groups()):return "/".join(m.groups())
    return None
def normalize_url(value):
    value=value.strip()
    if len(value)>2048:raise ValueError("Link is too long.")
    if "://" not in value:value="https://"+value
    p=urllib.parse.urlsplit(value)
    if p.scheme not in ("http","https") or not p.hostname or p.username or p.password:raise ValueError("Enter a valid HTTP or HTTPS link without credentials.")
    try:
        p.port
    except ValueError:raise ValueError("Invalid port.")
    return urllib.parse.urlunsplit((p.scheme,p.netloc,p.path or "/",p.query,""))
def public_url(value, local_origin=None):
    value=normalize_url(value);p=urllib.parse.urlsplit(value)
    if local_origin and origin(value)==local_origin and p.hostname in ("localhost","127.0.0.1","::1"):return value
    if p.port not in (None,80,443):raise ValueError("Public links must use standard HTTP(S) ports.")
    if p.hostname.lower() in ("localhost","localhost.localdomain") or p.hostname.endswith((".local",".internal",".localhost")):raise ValueError("Private or local addresses are not accepted.")
    try:ips={a[4][0] for a in socket.getaddrinfo(p.hostname,p.port or (443 if p.scheme=="https" else 80),type=socket.SOCK_STREAM)}
    except OSError as e:raise OSError("Domain could not be resolved: "+str(e))
    if not ips or any(not ipaddress.ip_address(i.split("%")[0]).is_global for i in ips):raise ValueError("Private, reserved or loopback destinations are blocked.")
    return value
def origin(u):
    p=urllib.parse.urlsplit(u)
    try:return (p.scheme,p.hostname,p.port or (443 if p.scheme=="https" else 80))
    except ValueError:return ("invalid",None,0)
def safe_path(u):
    p=urllib.parse.urlsplit(u)
    return not DANGEROUS.search(urllib.parse.unquote(p.path+"?"+p.query)) and not ASSET.search(p.path)
class Redirect(urllib.request.HTTPRedirectHandler):
    def __init__(self,local_origin):self.local_origin=local_origin;self.hops=0
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        self.hops+=1
        if self.hops>5:raise ValueError("Redirect limit reached.")
        public_url(newurl,self.local_origin)
        return super().redirect_request(req,fp,code,msg,headers,newurl)
def fetch(url,method="GET",local_origin=None,timeout=12,maxbody=MAX_BODY):
    url=public_url(url,local_origin)
    opener=urllib.request.build_opener(Redirect(local_origin))
    req=urllib.request.Request(url,headers={"User-Agent":AGENT,"Accept":"text/html,application/xhtml+xml,application/json;q=0.8,*/*;q=0.1"},method=method)
    start=time.monotonic()
    try:response=opener.open(req,timeout=timeout)
    except urllib.error.HTTPError as e:response=e
    with response:
        data=response.read(maxbody+1)[:maxbody] if method!="HEAD" else b""
        return {"url":response.geturl(),"status":response.code,"headers":{k.lower():v for k,v in response.headers.items()},"body":data,"ms":round((time.monotonic()-start)*1000)}
class PageParser(HTMLParser):
    def __init__(self):
        super().__init__();self.title="";self.in_title=False;self.lang="";self.links=[];self.images=[];self.forms=0;self.inputs=[];self.scripts=[];self.meta_viewport=False;self.headings=[];self.labels=set()
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag=="html":self.lang=a.get("lang","")
        if tag=="title":self.in_title=True
        if tag=="a" and a.get("href"):self.links.append(a["href"])
        if tag=="img":self.images.append(a)
        if tag=="form":self.forms+=1
        if tag in ("input","textarea","select"):self.inputs.append(a)
        if tag=="label" and a.get("for"):self.labels.add(a["for"])
        if tag=="script" and a.get("src"):self.scripts.append(a["src"])
        if tag=="meta" and a.get("name","").lower()=="viewport":self.meta_viewport=True
        if tag in ("h1","h2","h3"):self.headings.append(tag)
    def handle_data(self,data):
        if self.in_title:self.title+=data
    def handle_endtag(self,tag):
        if tag=="title":self.in_title=False

FEATURES={
 "storage":("Storage / full-disk recovery",r"disk|storage|cloud drive|enospc|space (?:is |runs )?full|file transfer|file system"),
 "auth":("Sign-in / account access",r"login|log in|sign[ -]?in|sign[ -]?up|auth|register|account|otp|password"),
 "search":("Search / filters",r"search|filter|browse|find"),
 "upload":("File upload / import",r"upload|import|attachment"),
 "download":("Download / export",r"download|export|backup|restore"),
 "forms":("Forms / input validation",r"form|submit|validat|feedback|contact|input"),
 "payments":("Payment / checkout",r"payment|checkout|purchase|cart|transaction|buy|billing"),
 "crud":("Create / edit / save data",r"creat|edit|save|delete|update|manage|organis|organiz"),
 "responsive":("Responsive layout",r"mobile|responsive|tablet|screen size|layout"),
 "offline":("Offline / recovery",r"offline|disconnect|retry|resume|interrupt|crash|network loss|recover"),
 "windows":("Windows desktop execution",r"windows|winfsp|desktop application|native app|\.exe|ntfs"),
 "api":("API / integration",r"\bapi\b|backend|integration|sync|server")}
def intent(problem,description):
    text=problem+" "+description
    return [key for key,(_,pat) in FEATURES.items() if re.search(pat,text,re.I)]
def unresolved_goals(tags,covered=()):
    explanation={
      "storage":"Requires a real bounded disk, the actual app's storage operation and an independent byte-for-byte verification. A website smoke check cannot establish this.",
      "auth":"Authenticated journeys need a disposable test account or existing E2E assertions; no credentials were provided.",
      "search":"A search/filter control must be exercised against known expected results.",
      "upload":"Real upload requires a test fixture and authorization to create data; no production file was uploaded.",
      "download":"Verify an actual downloaded fixture against a known hash. No production data was downloaded.",
      "forms":"Actual form submissions can create data or contact people; only local validation was examined.",
      "payments":"Requires a sandbox payment provider and test credentials; no real payment was attempted.",
      "crud":"Needs isolated sample records and authorization to mutate them; no live records were modified.",
      "responsive":"Requires a real browser viewport test.",
      "offline":"Requires a controlled offline/reconnect or failure-injection scenario and known expected behavior.",
      "windows":"Requires a real Windows desktop/runtime and app-specific assertions.",
      "api":"Requires known test endpoints and expected response schemas; arbitrary production mutations are not attempted."}
    return [check(FEATURES[t][0],"blocked",explanation[t],"Requested scenario") for t in tags if t not in covered]

def web_checks(url,tags,progress=lambda *_:None,local_origin=None,browser=True):
    out=[];covered=set();progress("Inspecting the live website")
    try:
        response=fetch(url,local_origin=local_origin);status=response["status"];final=response["url"]
        out.append(check("Page availability","pass" if 200<=status<400 else "fail",f"HTTP {status} · {response['ms']} ms · {final}","HTTP",fix="Inspect the deployment logs, routing and server errors." if status>=400 else ""))
        if not 200<=status<400:return out+unresolved_goals(tags)
        content=response["headers"].get("content-type","")
        if "html" not in content and not response["body"].lstrip().lower().startswith((b"<!doctype html",b"<html")):
            out.append(check("Response type","pass",f"Received {content or 'unknown type'}; {len(response['body'])} bytes (bounded sample).","HTTP"))
            out.append(check("Browser journey","blocked","URL is not an HTML page. An endpoint-specific contract is needed.","Browser"))
            return out+unresolved_goals(tags)
        doc=PageParser();doc.feed(response["body"].decode("utf-8","replace"))
        out.append(check("Document title","pass" if doc.title.strip() else "warning",doc.title.strip()[:200] or "No title in initial HTML; client rendering may add one.","HTML"))
        out.append(check("Mobile viewport metadata","pass" if doc.meta_viewport else "warning","Viewport meta tag present." if doc.meta_viewport else "No viewport tag in initial HTML; inspect actual responsive rendering.","HTML"))
        if urllib.parse.urlsplit(final).scheme!="https" and not local_origin:out.append(check("Encrypted connection","warning","Final destination uses HTTP rather than HTTPS.","HTTP",fix="Serve the app over HTTPS and redirect HTTP traffic."))
        elif not local_origin:out.append(check("Encrypted connection","pass","Final destination uses HTTPS; standard TLS verification succeeded.","HTTP"))
        links=list(dict.fromkeys(urllib.parse.urljoin(final,a).split("#")[0] for a in doc.links if not a.startswith(("#","mailto:","tel:","javascript:"))))
        internal=[u for u in links if origin(u)==origin(final) and u!=final and safe_path(u)][:6]
        progress("Checking discovered navigation")
        for link in internal:
            try:
                p=fetch(link,local_origin=local_origin,maxbody=32000,timeout=7)
                out.append(check("Navigation: "+urllib.parse.urlsplit(link).path,"pass" if 200<=p["status"]<400 else "fail",f"HTTP {p['status']} · {p['ms']} ms","HTTP",url=link,fix="Repair the link or route, and make sure deep links work on the server." if p["status"]>=400 else ""))
            except Exception as e:out.append(check("Navigation: "+urllib.parse.urlsplit(link).path,"blocked",str(e),"HTTP",url=link))
        missing=sum(1 for i in doc.images if "alt" not in i)
        if doc.images:out.append(check("Image text alternatives","warning" if missing else "pass",f"{missing} of {len(doc.images)} initial HTML images lack an alt attribute.","Accessibility",fix="Provide meaningful alt text, or empty alt for decorative images." if missing else ""))
        out.append(check("Forms and controls discovered","pass",f"Initial HTML has {doc.forms} forms and {len(doc.inputs)} inputs; {len(doc.links)} links. Discovery only.","HTML"))
    except Exception as e:
        out.append(check("Reach website","blocked",str(e),"HTTP"));return out+unresolved_goals(tags)
    if browser:
        progress("Running browser journeys")
        b,c=browser_checks(final,tags,local_origin)
        out.extend(b);covered.update(c)
    else:out.append(check("Browser journey","blocked","Browser execution disabled in this environment.","Browser"))
    if not internal and not any(x["kind"]=="Browser" and x["status"]=="pass" for x in out):
        out.append(check("Navigation coverage","blocked","No qualifying rendered links were exercised.","Coverage"))
    out+=unresolved_goals(tags,covered)
    return out

def browser_checks(url,tags,local_origin=None):
    """Fresh, read-only browser. GET/HEAD only, no credentials, no destructive link clicks."""
    out=[];covered=set()
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return [check("Rendered browser checks","blocked","Playwright is not installed. Run setup_browser.py once.","Browser")],covered
    try:
        with sync_playwright() as p:
            kw={"headless":True}
            executable=os.environ.get("TESTBENCH_CHROMIUM")
            if executable:kw["executable_path"]=executable
            b=p.chromium.launch(**kw)
            try:
                ctx=b.new_context(viewport={"width":1440,"height":900},accept_downloads=False,service_workers="block")
                errors=[];failed=[];blocked=[];count=[0];cache={}
                def route(r):
                    u=r.request.url;method=r.request.method
                    if method not in ("GET","HEAD") or (r.request.is_navigation_request() and not safe_path(u)):
                        blocked.append(method+" "+urllib.parse.urlsplit(u).path[:150]);return r.abort()
                    key=origin(u)
                    try:
                        if key not in cache:cache[key]=public_url(u,local_origin)
                        count[0]+=1
                        if count[0]>240:return r.abort()
                        return r.continue_()
                    except Exception:return r.abort()
                ctx.route("**/*",route)
                if hasattr(ctx,"route_web_socket"):ctx.route_web_socket("**/*",lambda ws:ws.close(code=1008,reason="Read-only test"))
                page=ctx.new_page();page.set_default_timeout(4500)
                page.on("pageerror",lambda e:errors.append(str(e)[:240]))
                page.on("response",lambda r:failed.append(str(r.status)+" "+urllib.parse.urlsplit(r.url).path[:150]) if r.status>=400 else None)
                page.on("dialog",lambda d:d.dismiss())
                page.goto(url,wait_until="domcontentloaded",timeout=20000)
                page.wait_for_timeout(900)
                body=page.locator("body").inner_text(timeout=5000).strip()
                rendered=check("Rendered application","pass" if body else "warning","Page displayed visible text." if body else "No visible body text; possible canvas-only interface or rendering failure.","Browser")
                try:
                    shot=page.screenshot(type="jpeg",quality=55,timeout=4500)
                    if len(shot)<=350000:rendered["screenshot"]=base64.b64encode(shot).decode("ascii")
                except Exception:pass
                out.append(rendered)
                out.append(check("Uncaught JavaScript errors","fail" if errors else "pass","; ".join(errors[:5]) or "No uncaught page errors during the observed initial render.","Browser",fix="Use the captured exception and stack in browser developer tools to identify the failing code." if errors else ""))
                out.append(check("Failed network responses","warning" if failed else "pass","; ".join(failed[:6]) or "No observed HTTP 4xx/5xx responses.","Browser"))
                # Real viewport comparisons, not screenshot inference.
                dimensions=[]
                for width,height in [(1440,900),(390,844)]:
                    page.set_viewport_size({"width":width,"height":height});page.wait_for_timeout(300)
                    dimensions.append(page.evaluate("({width:innerWidth, scroll:document.documentElement.scrollWidth})"))
                overflow=[d for d in dimensions if d["scroll"]>d["width"]+2]
                out.append(check("Desktop and mobile overflow","warning" if overflow else "pass",f"Measured viewport/document widths: {dimensions}.","Browser",fix="Inspect fixed-width containers and overflow on the narrow viewport." if overflow else ""))
                covered.add("responsive")
                broken=page.locator("img").evaluate_all("(imgs)=>imgs.filter(i=>i.complete && !i.naturalWidth && i.getAttribute('src')).slice(0,6).map(i=>i.getAttribute('src'))")
                out.append(check("Rendered images","warning" if broken else "pass",", ".join(str(v)[:150] for v in broken) or "No observed failed completed image elements.","Browser"))
                unlabeled=page.locator("input:not([type=hidden]):not([type=submit]):not([type=button]),textarea,select").evaluate_all("(els)=>els.filter(e=> !e.labels?.length && !e.getAttribute('aria-label') && !e.getAttribute('aria-labelledby') && e.getBoundingClientRect().width>0).length")
                out.append(check("Form labels","warning" if unlabeled else "pass",f"{unlabeled} visible input elements lack a linked label or explicit ARIA name (basic check).","Accessibility"))
                if "search" in tags:
                    search=page.locator('input[type=search]:visible, input[role=searchbox]:visible, input[placeholder*="search" i]:visible')
                    if search.count():
                        field=search.first;before=page.locator("body").inner_text()[:20000]
                        field.fill("testbench nonexistent query");page.wait_for_timeout(500)
                        after=page.locator("body").inner_text()[:20000]
                        field.fill("")
                        out.append(check("Search input interaction","pass","Synthetic query entered and cleared; "+("visible text changed." if before!=after else "no visible result change observed. Relevance not verified."),"Browser"))
                required=page.locator("input[required]:visible,textarea[required]:visible,select[required]:visible")
                if required.count():
                    invalid=required.evaluate_all("(els)=>els.filter(e=>!e.checkValidity()).length")
                    out.append(check("Native required-field validation","pass" if invalid else "warning",f"{invalid} of {required.count()} visible required fields are currently invalid as reported by browser validity API; no form was submitted.","Browser"))
                # Click a genuine, safe same-origin link and assert navigation.
                candidates=page.locator("a[href]:visible").evaluate_all("(els)=>els.slice(0,80).map(e=>({href:e.href,text:(e.innerText||e.getAttribute('aria-label')||'').trim()}))")
                for idx,a in enumerate(candidates):
                    dest=a["href"]
                    if origin(dest)!=origin(url) or dest.split("#")[0]==page.url.split("#")[0] or not safe_path(dest):continue
                    try:
                        old=page.url
                        link=page.locator("a[href]:visible").nth(idx)
                        if not a["text"] or link.count()==0 or link.evaluate("(e)=>e.href")!=dest:continue
                        link.click(timeout=4000,no_wait_after=True);page.wait_for_timeout(700)
                        if page.url!=old:out.append(check("Browser navigation","pass","Clicked "+a["text"][:100]+"; reached "+page.url,"Browser"))
                        else:out.append(check("Browser navigation","warning","Clicked "+a["text"][:100]+"; URL did not change. May be an in-page action.","Browser"))
                    except Exception as e:out.append(check("Browser navigation","warning",str(e)[:500],"Browser"))
                    break
                if blocked:out.append(check("Protected live-data actions","blocked",f"{len(blocked)} write or sensitive navigation requests were prevented. This is not an application failure.","Safety"))
                ctx.close()
            finally:b.close()
    except Exception as e:out.append(check("Rendered browser checks","blocked",str(e)[:900]+" · Install a compatible Chromium browser with setup_browser.py.","Browser"))
    return out,covered

def inspect_repo(root):
    """No execution. Read only small regular files, avoid symlinks."""
    root=Path(root);manifests=[];tests=[];n=0;readme="";packages=[]
    for based,dirs,files in os.walk(root,followlinks=False):
        dirs[:]=[d for d in sorted(dirs) if d not in (".git","node_modules",".venv","vendor","dist","build",".next",".testbench") and not (Path(based)/d).is_symlink()]
        for name in sorted(files):
            p=Path(based)/name
            if p.is_symlink():continue
            n+=1;rel=p.relative_to(root).as_posix()
            if n>25000:break
            if name in ("package.json","pyproject.toml","requirements.txt","go.mod","Cargo.toml","Package.swift","pom.xml","build.gradle","build.gradle.kts") or name.endswith((".sln",".csproj")):
                manifests.append(rel)
            if re.search(r"(^|/)(tests?|__tests__)/|\.(test|spec)\.|(^|/)test_.*\.py$|_test\.go$",rel,re.I):tests.append(rel)
            if name=="package.json" and p.stat().st_size<300000:
                try:
                    d=json.loads(p.read_text(encoding="utf-8"));packages.append({"path":rel,"name":str(d.get("name","")),"scripts":{k:v for k,v in d.get("scripts",{}).items() if isinstance(v,str)},"deps":list(d.get("dependencies",{}))+list(d.get("devDependencies",{})),"homepage":str(d.get("homepage",""))})
                except Exception:pass
            if p.parent==root and name.lower().startswith("readme"):
                try:readme=p.read_text(encoding="utf-8",errors="replace")[:50000]
                except Exception:pass
        if n>25000:break
    native=bool(any(re.search(r"(^|/)windows(/|$)|\.sln$|\.csproj$",x,re.I) for x in manifests) or any("electron" in x["deps"] for x in packages))
    return {"files":n,"manifests":manifests[:100],"tests":tests[:300],"packages":packages[:12],"native":native,"readme":readme}
def clone_repo(ref,where,commit=""):
    if not re.fullmatch(r"[\w.-]+/[\w.-]+",ref) or any(v in (".","..") for v in ref.split("/")):raise ValueError("Invalid repository.")
    env={**os.environ,"GIT_TERMINAL_PROMPT":"0","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":os.devnull}
    if os.environ.get("SSL_CERT_FILE"):env["GIT_SSL_CAINFO"]=os.environ["SSL_CERT_FILE"]
    url="https://github.com/"+ref
    cmd=["git","-c","core.hooksPath="+os.devnull,"-c","protocol.file.allow=never"]
    def go(args):
        p=subprocess.run(cmd+args,env=env,capture_output=True,text=True,timeout=110)
        if p.returncode:raise RuntimeError((p.stderr or p.stdout)[-500:])
        return p.stdout.strip()
    if commit:
        if not re.fullmatch(r"[0-9a-f]{40}",commit):raise ValueError("Invalid commit.")
        Path(where).mkdir(parents=True,exist_ok=True);go(["-C",str(where),"init"]);go(["-C",str(where),"remote","add","origin",url]);go(["-C",str(where),"fetch","--depth=1","origin",commit]);go(["-C",str(where),"checkout","--detach","FETCH_HEAD"])
    else:go(["clone","--depth=1","--no-recurse-submodules","--single-branch",url,str(where)])
    return go(["-C",str(where),"rev-parse","HEAD"])
def repo_inspection(info,commit):
    return [
      check("Repository retrieved","pass",f"{info['files']} regular files scanned at commit {commit[:12]}.","Source"),
      check("Technology auto-detection","pass" if info["manifests"] else "warning",", ".join(info["manifests"][:15]) or "No recognized dependency manifest.","Source"),
      check("Automated tests discovered","pass" if info["tests"] else "warning",f"{len(info['tests'])} candidate files. "+", ".join(info["tests"][:7])+" Discovery is not execution.","Source")]
def deployment_url(info):
    pattern=r"https://[A-Za-z0-9.-]+\.(?:vercel\.app|netlify\.app|pages\.dev|github\.io|web\.app|onrender\.com)(?:/[^\s<>\"'\)\]]*)?"
    for p in info["packages"]:
        v=p["homepage"]
        if re.fullmatch(pattern,v):return v
    m=re.search(pattern,info["readme"])
    return m[0] if m else None

def runner_config():
    name=os.environ.get("TESTBENCH_RUNNER_REPO","").strip();token=os.environ.get("TESTBENCH_GITHUB_TOKEN","").strip()
    if not name:
        try:name=json.loads((BASE/"runner-config.json").read_text(encoding="utf-8"))["repo"]
        except Exception:name=""
    if name and not token and shutil.which("gh"):
        try:
            p=subprocess.run(["gh","auth","token","--hostname","github.com"],capture_output=True,text=True,timeout=7)
            if not p.returncode:token=p.stdout.strip()
        except Exception:pass
    return (name,token) if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",name) and token else None

def github_json(path,token,method="GET",body=None,timeout=25):
    req=urllib.request.Request("https://api.github.com"+path,data=json.dumps(body).encode() if body is not None else None,method=method,headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","User-Agent":AGENT,"Content-Type":"application/json","X-GitHub-Api-Version":"2022-11-28"})
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a,**k):return None
    with urllib.request.build_opener(NoRedirect()).open(req,timeout=timeout) as r:
        raw=r.read(2_000_001)
        if len(raw)>2_000_000:raise RuntimeError("GitHub API response exceeds limit.")
        return json.loads(raw) if raw else {}
def remote_run(ref,commit,tags,native,progress):
    conf=runner_config()
    if not conf:return None
    name,token=conf
    import uuid
    marker=uuid.uuid4().hex;workflow="testbench.yml";base="/repos/"+name
    runner_label="Windows runner" if native else "Linux runner"
    progress("Starting the GitHub Actions "+runner_label)
    github_json(base+"/actions/workflows/"+workflow+"/dispatches",token,"POST",{"ref":os.environ.get("TESTBENCH_RUNNER_REF","main"),"inputs":{"target":ref,"commit":commit,"tags":",".join(tags),"platform":"windows" if native else "linux","request_id":marker}})
    deadline=time.monotonic()+45*60;run=None;last_status=None
    while time.monotonic()<deadline:
        data=github_json(base+"/actions/workflows/"+workflow+"/runs?event=workflow_dispatch&per_page=30",token)
        run=next((r for r in data.get("workflow_runs",[]) if r.get("display_title")=="TestBench "+marker),None)
        if run:
            status=run.get("status","queued")
            if status!=last_status:
                progress(runner_label+": "+str(status).replace("_"," "))
                last_status=status
            if status=="completed":break
        time.sleep(12)
    if not run or run.get("status")!="completed":raise TimeoutError("Runner did not finish within 45 minutes.")
    progress("Downloading evidence from the "+runner_label)
    artifacts=github_json(base+"/actions/runs/"+str(int(run["id"]))+"/artifacts",token)
    art=next((a for a in artifacts.get("artifacts",[]) if a.get("name")=="testbench-evidence-"+marker and not a.get("expired")),None)
    if not art:raise RuntimeError("Runner finished without a report artifact: "+str(run.get("conclusion")))
    # Authorize the API call only. The redirect's signed storage URL does not receive the token.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a,**k):return None
    req=urllib.request.Request("https://api.github.com"+base+"/actions/artifacts/"+str(int(art["id"]))+"/zip",headers={"Authorization":"Bearer "+token,"User-Agent":AGENT})
    try:
        response=urllib.request.build_opener(NoRedirect()).open(req,timeout=30)
    except urllib.error.HTTPError as e:
        if e.code not in (301,302,303,307,308):raise
        loc=e.headers["Location"];public_url(loc);response=urllib.request.urlopen(loc,timeout=30)
    with response:raw=response.read(8_000_001)
    if len(raw)>8_000_000:raise RuntimeError("Runner artifact too large.")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        f=next((i for i in z.infolist() if i.filename=="report.json" and i.file_size<2_000_000),None)
        if not f:raise RuntimeError("No bounded report.json in artifact.")
        report=json.loads(z.read(f))
    if report.get("commit")!=commit or report.get("repository")!=ref:raise RuntimeError("Runner report target mismatch.")
    if native and not str(report.get("platform","")).startswith("Windows"):
        raise RuntimeError("The runner report did not verify Windows execution.")
    results=[]
    for r in report.get("results",[])[:120]:
        if not isinstance(r,dict) or r.get("status") not in ("pass","fail","warning","blocked"):continue
        entry=check(r.get("name","Runner check"),r["status"],r.get("detail",""),r.get("kind","Runner"),log=str(r.get("log",""))[-16000:],fix=str(r.get("fix",""))[:2000])
        shot=r.get("screenshot","")
        if isinstance(shot,str) and len(shot)<500000 and re.fullmatch(r"[A-Za-z0-9+/=]+",shot):entry["screenshot"]=shot
        results.append(entry)
    if not results:raise RuntimeError("No valid runner test results.")
    return results,str(run.get("html_url",""))

def diagnose(results,ref=None):
    """Evidence-driven, bounded official documentation + public issue lookup. No arbitrary log upload."""
    rules=[
      (r"enospc|disk.?full|partial file changed", "Disk-full recovery","https://nodejs.org/api/fs.html","ENOSPC"),
      (r"winfsp|mount","Windows filesystem mounting","https://winfsp.dev/doc/","WinFsp mount"),
      (r"module not found|cannot find module|npm ci|dependency","Dependency installation","https://docs.npmjs.com/cli/v10/commands/npm-ci","dependency"),
      (r"javascript|uncaught","JavaScript errors","https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Errors","JavaScript error"),
      (r"navigation|http [45]\d\d|route","HTTP error codes","https://developer.mozilla.org/en-US/docs/Web/HTTP/Status","routing"),
      (r"overflow|viewport","Responsive overflow","https://developer.mozilla.org/en-US/docs/Web/CSS/overflow","responsive overflow"),
      (r"alt attribute|text alternatives|form labels","Accessible names and labels","https://www.w3.org/WAI/tutorials/forms/labels/","accessibility"),
      (r"timeout|timed out","Managing timeouts","https://playwright.dev/docs/test-timeouts","timeout")]
    sources=[];seen=set()
    for row in results:
        if row["status"] not in ("fail","warning"):continue
        text=row["name"]+" "+row["detail"]+" "+row.get("log","")
        matching=next((x for x in rules if re.search(x[0],text,re.I)),None)
        if not row.get("fix"):
            row["fix"]="Reproduce the reported observation in a disposable environment and inspect the associated logs before changing code."
        if matching and matching[2] not in seen:
            seen.add(matching[2]);sources.append({"title":matching[1],"url":matching[2],"query":matching[3],"status":"reference"})
    class DocText(HTMLParser):
        def __init__(self):super().__init__();self.skip=0;self.parts=[]
        def handle_starttag(self,tag,attrs):
            if tag in ("script","style","nav","header","footer"):self.skip+=1
        def handle_endtag(self,tag):
            if tag in ("script","style","nav","header","footer") and self.skip:self.skip-=1
        def handle_data(self,data):
            if not self.skip and data.strip():self.parts.append(data.strip())
    def lookup(source):
        try:
            p=fetch(source["url"],timeout=6,maxbody=500000)
            source["status"]="retrieved" if 200<=p["status"]<400 else "unavailable"
            source["http_status"]=p["status"]
            if source["status"]=="retrieved":
                parser=DocText();parser.feed(p["body"].decode("utf-8","replace"));terms=source["query"].lower().split()
                matches=[x for x in parser.parts if len(x.split())>7 and any(t in x.lower() for t in terms)]
                matches.sort(key=lambda x:sum(t in x.lower() for t in terms),reverse=True)
                if matches:source["excerpt"]=" ".join(matches[0].split()[:24])+" …"
        except Exception:source["status"]="unavailable"
        return source
    with ThreadPoolExecutor(max_workers=4) as pool:sources=list(pool.map(lookup,sources[:4]))
    if ref and sources:
        q=urllib.parse.urlencode({"q":"repo:"+ref+" is:issue "+sources[0]["query"],"per_page":3})
        try:
            req=urllib.request.Request("https://api.github.com/search/issues?"+q,headers={"User-Agent":AGENT,"Accept":"application/vnd.github+json"})
            with urllib.request.urlopen(req,timeout=6) as r:data=json.loads(r.read(500000))
            for item in data.get("items",[])[:3]:
                url=item.get("html_url","")
                if url.startswith("https://github.com/"):sources.append({"title":str(item.get("title","Issue"))[:160],"url":url,"status":"issue match"})
        except Exception:pass
    return sources
def report_for(url,problem,description,progress=lambda *_:None,local_origin=None):
    tags=intent(problem,description);ref=repo_ref(url);r={"url":url,"problem":problem,"description":description,"targets":[FEATURES[t][0] for t in tags],"results":[],"sources":[],"mode":"Web","commit":"","runner_url":""}
    if ref:
        r["mode"]="Repository";progress("Retrieving the repository")
        try:
            with tempfile.TemporaryDirectory(prefix="testbench-source-") as temp:
                root=Path(temp)/"repo";commit=clone_repo(ref,root);r["commit"]=commit
                info=inspect_repo(root);r["results"].extend(repo_inspection(info,commit))
                native=info["native"] or "windows" in tags
                r["platform"]="Windows" if native else "Linux / web"
                progress("Selecting checks from your description")
                remote=None
                if runner_config():
                    try:
                        remote,runurl=remote_run(ref,commit,tags,native,progress);r["runner_url"]=runurl;r["results"]+=remote
                    except Exception as e:r["results"].append(check("Isolated execution","blocked",str(e)[:500],"Runner"))
                else:r["results"].append(check("Application execution","blocked","No isolated runner is connected. Source was inspected, but repository code was not executed on the host.","Runner"))
                if not native:
                    deployed=deployment_url(info)
                    if deployed:
                        r["results"]+=web_checks(deployed,tags,progress,local_origin)
                if not remote and (native or not deployment_url(info)):r["results"]+=unresolved_goals(tags)
                if not native and not deployment_url(info) and not remote:r["results"].append(check("End-to-end application journey","blocked","No recognized live deployment or isolated runner. A source listing is not an end-to-end test.","Coverage"))
        except Exception as e:r["results"].append(check("Repository retrieval","blocked",str(e)[:900],"Source"));r["results"]+=unresolved_goals(tags)
    elif ASSET.search(urllib.parse.urlsplit(url).path):
        r["mode"]="Native artifact"
        progress("Checking installer availability")
        try:
            p=fetch(url,"HEAD",local_origin=local_origin);r["results"].append(check("Installer availability","pass" if 200<=p["status"]<400 else "fail",f"HTTP {p['status']} · {p['headers'].get('content-type','unknown type')}","HTTP"))
        except Exception as e:r["results"].append(check("Installer availability","blocked",str(e),"HTTP"))
        r["results"].append(check("Installer and native GUI execution","blocked","Direct installer links require a trusted application-specific installation and GUI adapter in a disposable VM. Paste the source repository if available.","Runner"));r["results"]+=unresolved_goals(tags)
    else:r["results"]=web_checks(url,tags,progress,local_origin)
    if not tags:r["results"].append(check("Custom problem-statement acceptance","blocked","The stated behavior has no recognized automatic assertion. Generic checks ran where possible; success of the app's unique business logic was not established.","Coverage"))
    progress("Researching fixes and assembling your report")
    r["sources"]=diagnose(r["results"],ref)
    return r
