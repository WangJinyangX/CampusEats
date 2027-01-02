"use strict";
const path=require("node:path"),{test}=require("node:test"),assert=require("node:assert/strict"),{observation}=require("./observe-app-hook.cjs");
const r=path.resolve("synthetic"),dep=path.join(r,"node_modules","core-js");
test("records actual source-defined hook but not an unrelated child/process",()=>{
 const pkg={name:"core-js",version:"3.50.0",scripts:{postinstall:"node -e \"try{require('./postinstall')}catch(e){}\""}};
 assert.equal(observation(r,dep,pkg,"postinstall",null,["-e","try{require('./postinstall')}catch(e){}"]).dependency,"core-js");
 assert.equal(observation(r,dep,pkg,"postinstall",null,["-e","process.exit(0)"]),null);
 assert.equal(observation(r,path.resolve("other"),pkg,"postinstall",null,[]),null);
});
test("only actual first-party script path counts as root",()=>{
 const pkg={name:"campuseats-admin",version:"1.3.0",scripts:{postinstall:"node tooling/apply-compat-patches.cjs"}};
 assert.equal(observation(r,r,pkg,"postinstall",path.join(r,"tooling","apply-compat-patches.cjs"),[]).dependency,"root");
 assert.equal(observation(r,r,pkg,"postinstall",path.join(r,"unrelated.js"),[]),null);
});

const {checkPhysicalPackage}=require("./frontend_lifecycle.cjs");
test("lock-bound admin npm alias checks actual published package, real physical name and all selecting edges",()=>{
 const rec={name:"@sxzz/popperjs-es",version:"2.11.8"};
 const edge={name:"@popperjs/core",spec:"npm:@sxzz/popperjs-es@^2.11.8",valid:true};
 const n={name:"@popperjs/core",packageName:rec.name,package:{name:rec.name},location:"node_modules/@popperjs/core",version:rec.version,edgesIn:[edge]};
 checkPhysicalPackage(n,rec,"admin");
 for(const bad of [{...n,location:"node_modules/other"},{...n,edgesIn:[]},{...n,edgesIn:[{...edge,valid:false}]},{...n,packageName:"other"}])
  assert.throws(()=>checkPhysicalPackage(bad,rec,"admin"));
 assert.throws(()=>checkPhysicalPackage(n,rec,"client"));
});
