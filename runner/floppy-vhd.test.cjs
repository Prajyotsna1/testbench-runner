// This test uses the runner's owned, near-full VHD, never a real system disk.
const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),p=require('node:path'),c=require('node:crypto');
const [volume,fixture]=process.argv.slice(2),project=p.resolve(process.env.FLOPPY_PROJECT||'.');
const {copy,stamp}=require(p.join(project,'Windows/app/files.js'));
test('Physical NTFS volume pressure: local copy fails safely',()=>{
 assert.equal(process.platform,'win32','Requires real Windows');
 assert.ok(/^[F-Z]:\\$/i.test(volume),'Only a dedicated VHD drive');assert.ok(fs.readdirSync(volume).some(x=>x.startsWith('testbench-')),'Ownership marker missing');
 const digest=x=>c.createHash('sha256').update(fs.readFileSync(x)).digest('hex');
 const original=digest(fixture),target=p.join(volume,'testbench-copy-'+c.randomUUID()),tmp=target+'.part';
 try {
  assert.throws(()=>copy({source:fixture,target,tmp,identity:stamp(fixture)}),e=>e.code==='ENOSPC'||/Incomplete write|disk full|space/i.test(e.message));
  assert.equal(digest(fixture),original);assert.equal(fs.existsSync(target),false);
 }finally{fs.rmSync(tmp,{force:true});fs.rmSync(target,{force:true})}
});
