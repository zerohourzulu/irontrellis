// Regenerates a snapshot's manifest (snapshot.jsonl) after a test changes files in it: canonical rows and the trailer's hash.
import fs from 'node:fs';
import {createHash} from 'node:crypto';
import path from 'node:path';
export const sha=b=>createHash('sha256').update(b).digest('hex');
const sort = x=>Array.isArray(x)?x.map(sort):x&&typeof x==='object'?Object.fromEntries(Object.keys(x).sort().map(k=>[k,sort(x[k])])):x;
const line=x=>JSON.stringify(sort(x))+'\n';
export function updateManifest(dir, editHeader=()=>{}, changed=[]) {
  const file=path.join(dir,'snapshot.jsonl');
  const rows=fs.readFileSync(file,'utf8').trimEnd().split('\n').map(s=>JSON.parse(s));
  const header=rows.shift(),trailer=rows.pop();
  editHeader(header);
  for (const name of changed) {
    const bytes=fs.readFileSync(path.join(dir,name));
    const row={path:name,bytes:bytes.length,sha256:sha(bytes)};
    const existing=rows.findIndex(r=>r.path===name);
    if(existing>=0) rows[existing]=row;
    else {
      const at=rows.findIndex(r=>r.path.startsWith('records/')&&Buffer.compare(Buffer.from(r.path),Buffer.from(name))>0);
      rows.splice(at<0?rows.length:at,0,row);
    }
  }
  const body=[header,...rows].map(line).join('');
  fs.writeFileSync(file,body+line({...trailer,files:rows.length,sha256OfLines:sha(body)}));
}

export function fixtureTree(dir) {
  return fs.readdirSync(dir,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name)).map(entry=>{
    const file=path.join(dir,entry.name),stat=fs.lstatSync(file);
    const value=stat.isDirectory()?fixtureTree(file):stat.isFile()?sha(fs.readFileSync(file)):stat.isSymbolicLink()?sha(fs.readlinkSync(file)):null;
    return [entry.name,stat.mode,stat.nlink,stat.size,value];
  });
}
