"use strict";
// Recipients are this install's own job-local audit file, never an application endpoint.
// Do not record arbitrary command arguments, environment, or absolute host paths.
const fs=require("node:fs"),path=require("node:path"),{createHash}=require("node:crypto");
const hash=x=>createHash("sha256").update(x).digest("hex");
const root=process.env.CAMPUSEATS_FRONTEND_HOOK_ROOT,output=process.env.CAMPUSEATS_FRONTEND_HOOK_EVIDENCE;
const events=new Set(["preinstall","install","postinstall","prepublish","preprepare","prepare","postprepare"]);
function observation(root,cwd,pkg,event,execFile,args) {
  if(!events.has(event))return null;
  const rel=path.relative(root,cwd).split(path.sep).join("/");
  const allowed={"":"root","node_modules/core-js":"core-js","node_modules/core-js-pure":"core-js-pure","node_modules/esbuild":"esbuild"};
  if(!(rel in allowed))return null;
  if(event!=="postinstall" || !pkg.scripts?.[event])return null;
  const id=allowed[rel];
  const action=pkg.scripts[event];
  // Only identify these known original entrypoints. Other children of the hook
  // cannot stand in for the hook itself.
  if(id==="root" && (!execFile || path.resolve(execFile)!==path.join(cwd,"tooling","apply-compat-patches.cjs")))return null;
  if(id==="esbuild" && (!execFile || path.resolve(execFile)!==path.join(cwd,"install.js")))return null;
  if(["core-js","core-js-pure"].includes(id) && !(args[0]==="-e"&&args[1]==="try{require('./postinstall')}catch(e){}"))return null;
  return {dependency:id,actualPackage:pkg.name+"@"+pkg.version,event,scriptSha256:hash(action),node:process.version};
}
if(root && output && events.has(process.env.npm_lifecycle_event)) {
  const dir=fs.realpathSync(process.cwd()),file=path.join(dir,"package.json");
  if(fs.existsSync(file)){const row=observation(root,dir,JSON.parse(fs.readFileSync(file)),process.env.npm_lifecycle_event,process.argv[1],process.execArgv);
    if(row)fs.appendFileSync(output,JSON.stringify(row)+"\n",{flag:"a"});}
}
module.exports={observation};
