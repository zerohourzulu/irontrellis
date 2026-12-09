// Gate traces are ordered boundary records. Store membership is a set keyed by
// process-local ID. Apply removals, then upserts. No history of dead IDs is held.
import {writeSync} from 'node:fs';
export function storeTrace(){
  let previous=new Map();
  return row=>{
    if(!row.stores){writeSync(1,JSON.stringify(row)+'\n');return;}
    const next=new Map(),removed=[],upsert=[];
    for(const entry of row.stores){
      const [id,line,bytes,source]=entry, before=previous.get(id);
      if(!before||before[1]!==line||before[2]!==bytes||before[3]!==source)upsert.push(entry);
      next.set(id,entry);
    }
    for(const id of previous.keys())if(!next.has(id))removed.push(id);
    previous=next;
    const {stores,...other}=row;
    writeSync(1,JSON.stringify({...other,removed,upsert,storeCount:stores.length})+'\n');
  };
}
