import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';
import { createReplayState } from '../src/state.ts';
import { carryIn, usageKey } from '../src/budgets.ts';

// Count index iteration as periods are added; the prior implementation made n(n+1)/2 visits.
test('period-index work stays bounded while used periods grow', () => {
  const counts=[];
  for (const n of [100,200,400]) {
    const state=createReplayState('irontrellis-event/2');
    const b={budgetId:'budget:1',period:{kind:'FIXED_WINDOW',lengthMs:1,originMs:0,carryUnused:true,carryCap:'1000'},
      amountCap:'10',firstPeriod:0,carryBase:null};
    let visited=0; const keys=state.budgetUsage.keys.bind(state.budgetUsage);
    state.budgetUsage.keys=function*(){for(const key of keys()){visited++;yield key;}};
    for(let i=0;i<n;i++){
      state.budgetUsage.set(usageKey(b.budgetId,i),{budgetId:b.budgetId,periodIndex:i,amount:'1',count:1});
      carryIn(state,b,i+1);
    }
    assert.ok(visited <= n, `index visits ${visited} exceed ${n}`);counts.push([n,visited]);
  }
  console.log('period-index visits:', JSON.stringify(counts));
});

test('tracked rollover cache agrees with the untracked reference across mutations and queries', () => {
  const fast=createReplayState('irontrellis-event/2');
  const slow=createReplayState('irontrellis-event/2');slow.budgetUsage=new Map();
  let b={budgetId:'budget:1',period:{kind:'FIXED_WINDOW',lengthMs:1,originMs:0,carryUnused:true,carryCap:'55'},
    amountCap:'10',firstPeriod:0,carryBase:null};
  let seed=137;const rnd=n=>{seed=(seed*1664525+1013904223)>>>0;return seed%n;};
  for(let i=0;i<500;i++) {
    const op=rnd(7), period=rnd(70), key=usageKey(b.budgetId,period);
    if(op<4){const record={budgetId:b.budgetId,periodIndex:period,amount:String(rnd(40)),count:1};fast.budgetUsage.set(key,record);slow.budgetUsage.set(key,record);}
    else if(op===4){fast.budgetUsage.delete(key);slow.budgetUsage.delete(key);}
    else if(op===5){ b={...b,amountCap:String(1+rnd(30)),period:{...b.period,carryCap:String(rnd(80))},carryBase:rnd(2)?null:{periodIndex:rnd(30),carryIn:String(rnd(30))}}; }
    else if(i%47===0){fast.budgetUsage.clear();slow.budgetUsage.clear();}
    for(const k of [period,rnd(80),80]) assert.equal(carryIn(fast,b,k),carryIn(slow,b,k),`iteration ${i}, period ${k}`);
  }
});

test('budget updates that establish a carry base do not rebuild the period index each time', () => {
  const state=createReplayState('irontrellis-event/2');
  let b={budgetId:'budget:1',period:{kind:'FIXED_WINDOW',lengthMs:1,originMs:0,carryUnused:true,carryCap:'1000'},amountCap:'10',firstPeriod:0,carryBase:null};
  let visited=0;const keys=state.budgetUsage.keys.bind(state.budgetUsage);
  state.budgetUsage.keys=function*(){for(const key of keys()){visited++;yield key;}};
  for(let i=0;i<400;i++) {
    state.budgetUsage.set(usageKey(b.budgetId,i),{budgetId:b.budgetId,periodIndex:i,amount:'1',count:1});
    const carry=carryIn(state,b,i);
    b={...b,amountCap:String(10+(i%3)),carryBase:{periodIndex:i,carryIn:carry.toString()}};
    carryIn(state,b,i);
  }
  assert.ok(visited<=400, `period index was visited ${visited} times`);
});
