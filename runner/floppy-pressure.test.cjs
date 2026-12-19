const {test}=require('node:test'), assert=require('node:assert/strict'), fs=require('node:fs'), p=require('node:path'), os=require('node:os'), crypto=require('node:crypto');
const project=p.resolve(process.env.FLOPPY_PROJECT || '.');
const {copy,stamp}=require(p.join(project,'Windows/app/files.js'));
const transfers=require(p.join(project,'Windows/app/transfers.js'));
const bytes=Buffer.alloc(1024*1024+27,0x61);
function temp(t){const root=fs.mkdtempSync(p.join(os.tmpdir(),'testbench-floppy-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));return root}
function fault(fn){
  const orig=fs.writeSync;let first=true,hit=false;
  fs.writeSync=function(fd,b,offset,len,pos){
    if(Buffer.isBuffer(b)&&b.length>=1024*1024){
      if(first){first=false;hit=true;return orig.call(fs,fd,b,offset,Math.min(len,4096),pos)}
      const e=new Error('Injected disk full (ENOSPC)');e.code='ENOSPC';throw e;
    }
    return orig.apply(fs,arguments)
  };
  return Promise.resolve().then(fn).finally(()=>{fs.writeSync=orig;assert.ok(hit,'fault was exercised')});
}
test('Floppy local copy preserves original and resumes after a short ENOSPC write',async t=>{
 const r=temp(t),source=p.join(r,'source'),tmp=p.join(r,'.part'),target=p.join(r,'target');
 fs.writeFileSync(source,bytes);const j={source,tmp,target,identity:stamp(source)};
 await assert.rejects(fault(()=>copy(j)));
 assert.deepEqual(fs.readFileSync(source),bytes);assert.equal(fs.existsSync(target),false);
 copy(j);assert.deepEqual(fs.readFileSync(target),bytes);
});
test('Floppy direct download can resume after ENOSPC leaves a partially written chunk',async t=>{
 const r=temp(t),records=new Map(), db={put:(k,v)=>records.set(v.id,structuredClone(v)),get:(k,id)=>structuredClone(records.get(id)),drop:(k,id)=>records.delete(id)};
 const run=async(args,opts,stdin,raw)=>{
  if(args[0]==='lsjson')return JSON.stringify({Size:bytes.length,ID:'stable',Hashes:{SHA256:crypto.createHash('sha256').update(bytes).digest('hex')}});
  if(typeof raw==='function'){raw(bytes);return}
  return bytes.subarray(Number(args[3]),Number(args[3])+Number(args[5]));
 };
 const x=transfers({db,run,remote:()=> 'test:remote',notify:()=>{}});
 await assert.rejects(fault(()=>x.download({id:'fixture',path:'data.bin',folder:r})),/ENOSPC/);
 const j=[...records.values()][0];assert.equal(j.offset,0);assert.equal(fs.statSync(j.tmp).size,4096);
 const restored=await x.resume({id:j.id});
 assert.deepEqual(fs.readFileSync(restored),bytes);
});
