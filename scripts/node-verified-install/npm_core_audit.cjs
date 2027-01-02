"use strict";
const fs=require("node:fs");
const path=require("node:path");
const {createRequire}=require("node:module");
const {pathToFileURL}=require("node:url");
const {createHash}=require("node:crypto");
const assert=require("node:assert/strict");
const {LOCKS,exact}=require("./frontend_plan.cjs");
const {withExclusiveReceipt}=require("./fixed_io.cjs");
const fixtureLocks=["39123e90433ac2fe11696067d9c97c8897500d05700d764905e4b28c45a43b18","cd84c3a4426095aa8415e2c1fe1fb1fc3d4300de621032e801d6d82b0402cce5"];
const hash=b=>createHash("sha256").update(b).digest("hex");
async function realAudit({tool,root,scope,cache,out}) {
  assert.equal(process.versions.node,"24.24.0");assert(["admin","client","fixture"].includes(scope));
  const actualRoot=fs.realpathSync(root),actualTool=fs.realpathSync(tool);
  const lock=path.join(actualRoot,"package-lock.json");const before=exact(lock,scope==="fixture"?fixtureLocks:LOCKS[scope]);
  exact(path.join(actualTool,"package-lock.json"),LOCKS.tool);
  const requireTool=createRequire(path.join(actualTool,"package.json"));
  const Arb=requireTool("@npmcli/arborist");
  assert.equal(requireTool("@npmcli/arborist/package.json").version,"10.0.5");
  return withExclusiveReceipt(out, async output => {
    // This is precisely npm CLI's advisory audit operation, not its mutating audit fix.
    // Keep full ordinary npm-compatible semantics; no advisory allowlist or severity omission.
    const arb=new Arb({path:actualRoot,registry:"https://registry.npmjs.org/",cache,audit:true,save:false,
      include:["dev","optional","peer"],omit:[],ignoreScripts:true,workspacesEnabled:true,fetchRetries:1,fetchTimeout:45000});
    await arb.audit({fix:false});
    if(!arb.auditReport||arb.auditReport.error)throw Error("Official npm advisory endpoint returned no usable report");
    const report=JSON.parse(JSON.stringify(arb.auditReport));
    // Persist original complete findings, even when the subsequent hard gate fails.
    fs.writeFileSync(output,JSON.stringify(report));
    assert.equal(report.auditReportVersion,2,"Unrecognized audit schema");
    const rows=JSON.parse(fs.readFileSync(lock)).packages,expected=Object.keys(rows).length-1;
    assert.equal(report.metadata?.dependencies?.total,expected,"Incomplete npm audit input");
    assert.equal(hash(fs.readFileSync(lock)),before,"Changed lock during advisory check");
    const {checkAudit}=await import(pathToFileURL(path.resolve(__dirname,"../verification/check-client-audit.mjs")));
    return checkAudit(report);
  });
}
if(require.main===module){
 const [tool,root,scope,cache,out]=process.argv.slice(2);
 realAudit({tool,root,scope,cache,out}).then(console.log).catch(e=>{console.error(e.message);process.exitCode=1;});
}
module.exports={realAudit};
