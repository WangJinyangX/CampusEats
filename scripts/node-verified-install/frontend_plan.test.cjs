"use strict";
const {test}=require("node:test"),assert=require("node:assert/strict");
const {graph,LINK,SOURCE}=require("./frontend_plan.cjs");
const target={os:"linux",cpu:"x64",libc:"glibc"};
const chk={checkPlatform(p){if(p.bad){const e=Error("architecture");e.code="EBADPLATFORM";throw e;}}};
function n(location,opts={}) {const x={location,isRoot:location==="",optional:false,edgesOut:new Map(),package:{},...opts};x.target=x;return x;}
function edge(from,to,name,opts={}){from.edgesOut.set(name,{name,from,to,spec:"1.0.0",valid:true,optional:false,type:"prod",...opts});}
function complete(root,...nodes){root.inventory=new Map([root,...nodes].map(x=>[x.location,x]));return root;}
test("actual platform omissions are constrained to the original optional subtree",()=>{
 const root=n(""),a=n("node_modules/a"),arm=n("node_modules/native-arm",{optional:true,package:{bad:true}}),sub=n("node_modules/wasm-helper",{optional:true});
 edge(root,a,"a");edge(a,arm,"native-arm",{optional:true,type:"optional"});edge(arm,sub,"wasm-helper");
 const p=graph(complete(root,a,arm,sub),chk,"admin",target);assert.deepEqual(p.physicalPaths,[a.location]);assert.deepEqual(p.inactivePaths,[arm.location,sub.location]);assert.equal(p.declaredPaths,3);
});
test("required platform mismatches, missing or invalid edges and unrelated optionals cannot vanish",()=>{
 const root=n(""),arm=n("node_modules/native-arm",{optional:true,package:{bad:true}});
 edge(root,arm,"native-arm");assert.throws(()=>graph(complete(root,arm),chk,"admin",target),/architecture/);
 root.edgesOut.clear();edge(root,null,"missing");assert.throws(()=>graph(root,chk,"admin",target),/Missing required/);
 root.edgesOut.clear();edge(root,arm,"bad",{valid:false});assert.throws(()=>graph(root,chk,"admin",target),/Invalid dependency/);
 root.edgesOut.clear();assert.throws(()=>graph(root,chk,"admin",target),/Unexplained/);
});
test("the single source checkout link and its own nested registry package are not flattened",()=>{
 const root=n(""),link=n(LINK,{isLink:true}),src=n(SOURCE),sub=n(SOURCE+"/node_modules/picomatch");
 link.target=src;edge(root,link,"fast-glob");edge(src,sub,"picomatch");edge(src,null,"not-installed",{type:"peerOptional"});
 const p=graph(complete(root,link,src,sub),chk,"client",target);assert.deepEqual(p.localPaths,[LINK]);assert.deepEqual(p.physicalPaths,[sub.location]);assert.equal(p.optionalPeerMissing.length,1);
 assert.throws(()=>graph(root,chk,"admin",target),/Unexpected local link/);
 const other=n("tooling/other");link.target=other;assert.throws(()=>graph(root,chk,"client",target),/Unexpected local link/);
});
test("bad target or unrelated owned workspace fails closed",()=>{
 const root=n(""),other=n("tooling/private");edge(root,other,"other");complete(root,other);
 assert.throws(()=>graph(root,chk,"admin",{os:"win32",cpu:"arm64"}),/Unsupported/);
 assert.throws(()=>graph(root,chk,"admin",target),/Unapproved local source/);
});
