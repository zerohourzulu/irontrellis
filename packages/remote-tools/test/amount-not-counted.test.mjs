// A tool with an amount field and no projection.amount passes money budgets with nothing deducted; the registry says so, once per tool.
import "../../../scripts/test-runner-only.mjs";
import test from 'node:test';
import assert from 'node:assert/strict';
import {createToolRegistry} from '../index.mjs';

const pay=(more={},fields={supplier:'text',price:'amount'})=>({id:'invoice.pay',action:'pay',resource:'account:main',fields,...more});
let service=0;
async function said(tools,times=1) {
  const messages=[],listen=warning=>messages.push(warning.message),serviceId='service:amount:'+(++service);process.on('warning',listen);
  let registry;try{for(let i=0;i<times;i++)registry=createToolRegistry({serviceId,account:'test',tools});await new Promise(done=>setImmediate(done));}finally{process.off('warning',listen);}
  return {registry,messages};
}
const quantities=registry=>registry.capture({intentId:'job:1',tool:'invoice.pay',arguments:{supplier:'Acme',price:80n},businessKey:'invoice:1',contractId:registry.contractId}).quantities;

test('an amount field without projection.amount is told once per tool, with the line to add, and nothing is refused',async()=>{
  const {registry,messages}=await said([pay()],3);
  assert.equal(messages.length,1,messages.join('\n'));
  assert.match(messages[0],/remote tool "invoice\.pay".*amount field "price".*money budgets deduct nothing/);
  assert.match(messages[0],/A budget with a --metric other than amount does not count it: declare the budget without --metric\..*changes the contract ID/);
  assert.deepEqual(quantities(registry),{});
  // The line, taken as it stands, is a valid projection: the amount is then passed on and nothing more is said.
  const line=/projection: (\{.*?\})/.exec(messages[0]);assert.notEqual(line,null,messages[0]);
  const repaired=await said([pay({projection:JSON.parse(line[1])})]);
  assert.deepEqual(quantities(repaired.registry),{amount:80n});assert.deepEqual(repaired.messages,[]);
});

test('the line keeps a counterparty projection and the unit of the other tools',async()=>{
  const {messages}=await said([pay({projection:{counterparty:'vendor'}},{vendor:'identifier',price:'amount'}),{...pay({projection:{amount:'price',unit:'USD-cent'}}),id:'invoice.refund'}]);
  assert.equal(messages.length,1,messages.join('\n'));
  assert.deepEqual(JSON.parse(/projection: (\{.*?\})/.exec(messages[0])[1]),{amount:'price',unit:'USD-cent',counterparty:'vendor'});
});

test('nothing is said for a tool that passes its amount on or has no amount field',async()=>{
  assert.deepEqual((await said([pay({projection:{amount:'price',unit:'EUR'}}),{...pay({},{supplier:'text',count:'integer'}),id:'invoice.note'}])).messages,[]);
});
