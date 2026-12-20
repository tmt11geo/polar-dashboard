// Run with Node.js 18+: node tests/activity.test.mjs
// Test internal functions without exposing them as production endpoints.
import {readFile} from "node:fs/promises";
const source=await readFile(new URL("../worker.js",import.meta.url),"utf8");
const {activityDay,fetchActivity,summarizeHealth}=await import("data:text/javascript;base64,"+Buffer.from(source+"\nexport {activityDay,fetchActivity,summarizeHealth};").toString("base64"));

import assert from "node:assert/strict";
const device=(id,start,steps,interval="60000")=>({deviceReference:{deviceId:id},activitySamples:[{stepSamples:{startTime:start,interval,steps}}]});
const d=(...devices)=>activityDay("2026-12-01",{activitiesPerDevice:devices});
assert.equal(d(device("a","12:00:00",[0,10,20])).steps,30);
assert.equal(d(device("a","12:00:00",[0])).steps,0);
assert.equal(d().steps,null);
assert.equal(d(device("a","12:00:00",[3,2]),device("b","12:01:00",[5])).steps,null);
assert.equal(d(device("a","12:00:00",[3]),device("b","12:01:00",[5])).steps,8);
assert.equal(d(device("a","12:00:00",[3]),device("a","12:00:00",[3])).steps,3);
assert.equal(d(device("a","12:00:00",[3]),device("a","12:00:00",[4])).steps,null);
assert.equal(d(device("a","12:00:00",[3, null])).steps,null);
assert.equal(d(device("a","12:00:00",[3,4],60000)).recordedMinutes,2);
assert.equal(d(device("a","23:59:00",[2,3])).steps,null);
const s=summarizeHealth({weight:[],sleep:[],exercise:[],activity:[d(device("a","12:00:00",[2,4])),d()],errors:{}},3);
assert.equal(s.activity.meanDailySteps,6);assert.equal(s.activity.missingDays,2);

// Mock AccessLink: list dates, then request one date at a time with samples.
const savedFetch=globalThis.fetch;
let calls=[];
globalThis.fetch=async u=>{
 const url=new URL(u);calls.push(url);
 assert.equal(url.pathname,"/v4/data/activity/list");
 if(!url.searchParams.has("features"))return Response.json({activityDays:[{date:"2026-12-01"},{date:"2026-12-02"},{date:"2026-12-01"}]});
 assert.equal(url.searchParams.get("features"),"samples");
 if(url.searchParams.get("from")==="2026-12-02")return new Response(null,{status:403});
 assert.equal(url.searchParams.get("to"),"2026-12-02");
 return Response.json({activityDays:[{date:"2026-12-01",activitiesPerDevice:[device("a","12:00:00",[3,5])]}]});
};
try{
 const out={activity:[],errors:{}};
 await fetchActivity(Date.parse("2026-12-01"),Date.parse("2026-12-03"),"mock-token",out);
 assert.equal(calls.length,3);
 assert.equal(out.activity[0].steps,8);
 assert.equal(out.activity[1].steps,null);
 assert.equal(out.activity[1].status,"fetch-error");
 assert.match(out.errors.activity,/403/);
}finally{globalThis.fetch=savedFetch}
console.log("Activity aggregation, summary and mocked AccessLink checks passed");
let directCalls=[];
globalThis.fetch=async u=>{const url=new URL(u);directCalls.push(url);return Response.json(url.searchParams.has("features")?{activityDays:[{date:url.searchParams.get("from"),activitiesPerDevice:[device("a","12:00:00",[1,2])]}]}:{activities:{activityDays:[]}});};
try{const out={activity:[],errors:{}};await fetchActivity(Date.parse("2026-12-01"),Date.parse("2026-12-03"),"mock-token",out);assert.equal(directCalls.length,3);assert.equal(out.activity.length,2);assert.equal(out.activity[1].steps,3);}finally{globalThis.fetch=savedFetch;}
console.log("Direct day lookup fallback passed");