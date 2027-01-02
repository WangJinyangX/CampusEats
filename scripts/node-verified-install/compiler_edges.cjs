"use strict";
// Project-specific evidence for the three compiler dependencies examined by the
// original npm ls command. It is not an implementation of npm ls.
const assert=require("node:assert/strict"),fs=require("node:fs"),path=require("node:path");
const {createRequire}=require("node:module");
const WS="tooling/fast-glob-compat", selected=new Set(["fast-glob","chokidar","jimp"]);
const EXPECTED=[
  ["","fast-glob","file:"+WS,"file:"+WS,WS,"@campuseats/fast-glob-compat","1.0.0"],
  ["node_modules/@dcloudio/uni-cli-shared","chokidar","3.6.0","4.0.3","node_modules/chokidar","chokidar","4.0.3"],
  ["node_modules/@dcloudio/uni-cli-shared","fast-glob","3.3.3","file:"+WS,WS,"@campuseats/fast-glob-compat","1.0.0"],
  ["node_modules/@dcloudio/uni-cloud","fast-glob","3.3.3","file:"+WS,WS,"@campuseats/fast-glob-compat","1.0.0"],
  ["node_modules/@dcloudio/uni-mp-weixin","jimp","0.10.3","1.6.1","node_modules/jimp","jimp","1.6.1"],
  ["node_modules/@dcloudio/vite-plugin-uni","fast-glob","3.3.3","file:"+WS,WS,"@campuseats/fast-glob-compat","1.0.0"],
  [WS,"chokidar","4.0.3","4.0.3","node_modules/chokidar","chokidar","4.0.3"]
];
const compare=(a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:a[1]<b[1]?-1:a[1]>b[1]?1:0;
function confirm(rows){assert.deepEqual([...rows].sort(compare),EXPECTED,"Compiler dependency edges or actual overrides changed");}
function verifyCompilerEdges(tree,root){
  const rows=[],paths=[];
  for(const n of tree.inventory.values()){
    if(n.isLink)continue;
    for(const edge of n.edgesOut.values()){
      if(!selected.has(edge.name))continue;
      const target=edge.to?.target;
      assert(target && edge.valid && !edge.missing && !edge.invalid);
      rows.push([n.location,edge.name,edge.rawSpec,edge.spec,target.location,target.packageName,target.version]);
    }
  }
  confirm(rows);
  // All relative locations and package names used here have just been checked
  // against the exact seven project-owned edges above. Confirm Node resolves the
  // real consumer's import into its expected physical package, not another copy.
  for(const [consumer,name,,,destination] of EXPECTED){
    const parent=path.join(root,consumer),target=path.join(root,destination);
    assert.equal(fs.realpathSync(parent),parent);assert.equal(fs.realpathSync(target),target);
    const resolved=fs.realpathSync(createRequire(path.join(parent,"package.json")).resolve(name));
    const member=path.relative(target,resolved);
    assert(member && !path.isAbsolute(member) && member!==".." && !member.startsWith(".."+path.sep));
    paths.push([consumer,name,member.split(path.sep).join("/")]);
  }
  return paths;
}
function verifyOfficialListing(root,doc){
  assert.equal(fs.realpathSync(doc.path),root);assert.equal(doc.name,"campuseats-client");
  const found=new Set();
  function relativePhysical(filepath){
    assert.equal(typeof filepath,"string");const rel=path.relative(root,fs.realpathSync(filepath));
    assert(!path.isAbsolute(rel) && rel!==".." && !rel.startsWith(".."+path.sep));return rel.split(path.sep).join("/");
  }
  const work=[doc];
  while(work.length){
    const current=work.pop();assert(!current.missing && !current.invalid && !current.extraneous && !current.problems?.length);
    for(const [name,child] of Object.entries(current.dependencies||{})){
      if(selected.has(name)){
        const row=[relativePhysical(current.path),name,relativePhysical(child.path),child.version],key=JSON.stringify(row);
        assert(!found.has(key),"Repeated selected edge");found.add(key);
      }
      work.push(child);
    }
  }
  const expected=EXPECTED.map(([consumer,name,,,target,,version])=>JSON.stringify([consumer,name,target,version]));
  assert.deepEqual([...found].sort(),expected.sort(),"Original npm listing and physical compiler graph differ");
}
module.exports={confirm,verifyCompilerEdges,verifyOfficialListing};
