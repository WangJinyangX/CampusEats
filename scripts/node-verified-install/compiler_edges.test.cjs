"use strict";
const test=require("node:test"),assert=require("node:assert/strict"),fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {confirm,verifyCompilerEdges,verifyOfficialListing}=require("./compiler_edges.cjs");
const cli="node_modules/@dcloudio/",ws="tooling/fast-glob-compat";
const targets={"fast-glob":[ws,"@campuseats/fast-glob-compat","1.0.0"],chokidar:["node_modules/chokidar","chokidar","4.0.3"],jimp:["node_modules/jimp","jimp","1.6.1"]};
const edges=[["","fast-glob","file:"+ws],[cli+"uni-cli-shared","chokidar","3.6.0"],[cli+"uni-cli-shared","fast-glob","3.3.3"],
  [cli+"uni-cloud","fast-glob","3.3.3"],[cli+"uni-mp-weixin","jimp","0.10.3"],[cli+"vite-plugin-uni","fast-glob","3.3.3"],[ws,"chokidar","4.0.3"]];
function packet(){
  return edges.map(([source,name,declared])=>[source,name,declared,name==="fast-glob"?"file:"+ws:targets[name][2],...targets[name]]);
}
test("all seven original consumers and override identities are required",()=>{
  const rows=packet();confirm(rows.toReversed());
  for(const changed of [rows.slice(1),[...rows,rows[0]],rows.map((v,i)=>i===1?[...v.slice(0,3),"3.6.0",...v.slice(4)]:v),
    rows.map((v,i)=>i===2?[...v.slice(0,4),"node_modules/wrong",...v.slice(5)]:v)])assert.throws(()=>confirm(changed));
});
function fake(t){
  const created=fs.mkdtempSync(path.join(os.tmpdir(),"campuseats-seven-edges-")),root=fs.realpathSync(created);
  t.after(()=>{assert.equal(fs.realpathSync(created),root);fs.rmSync(root,{recursive:true,force:true});});
  const nodes=new Map(),get=loc=>{if(!nodes.has(loc))nodes.set(loc,{location:loc,edgesOut:new Map()});return nodes.get(loc);};
  const put=(loc,version="1.0.0")=>{const d=path.join(root,loc);fs.mkdirSync(d,{recursive:true});
    fs.writeFileSync(path.join(d,"package.json"),JSON.stringify({version,main:"entry.cjs"}));
    fs.writeFileSync(path.join(d,"entry.cjs"),"module.exports=true;");};
  for(const [n,p] of Object.entries(targets)){put(p[0],p[2]);if(n==="fast-glob"){fs.mkdirSync(path.join(root,"node_modules"),{recursive:true});
    fs.symlinkSync(path.join(root,ws),path.join(root,"node_modules/fast-glob"),process.platform==="win32"?"junction":"dir");}}
  for(const [loc,name,rawSpec,spec,dest,actual,version] of packet()){
    if(loc && loc!==ws)put(loc);const target=get(dest);Object.assign(target,{packageName:actual,version});
    get(loc).edgesOut.set(name,{name,rawSpec,spec,valid:true,missing:false,invalid:false,to:{target}});
  }
  return {tree:{inventory:nodes},root,put};
}
test("actual consumer requires the expected physical module",t=>{
  const {tree,root}=fake(t);assert.equal(verifyCompilerEdges(tree,root).length,7);
});
test("Node resolving to a nested same-version module fails even if Arborist still names the reviewed root copy",t=>{
  const {tree,root,put}=fake(t);put(cli+"uni-mp-weixin/node_modules/jimp","1.6.1");
  assert.throws(()=>verifyCompilerEdges(tree,root));
});
test("the original npm long JSON listing must identify each real consumer and target",t=>{
  const {root}=fake(t);const listing={name:"campuseats-client",path:root,dependencies:{}};
  const body=(loc,name)=>({name,path:path.join(root,loc),dependencies:{}});
  for(const [consumer,name,,,target,,version] of packet()){
    let parent=listing;
    if(consumer===ws){parent=listing.dependencies["fast-glob"];}
    else if(consumer){const logical=consumer.slice("node_modules/".length);parent=listing.dependencies[logical]??=body(consumer,logical);}
    parent.dependencies[name]={...body(target,name),version};
  }
  verifyOfficialListing(root,listing);delete listing.dependencies["@dcloudio/uni-cloud"].dependencies["fast-glob"];
  assert.throws(()=>verifyOfficialListing(root,listing));
});
