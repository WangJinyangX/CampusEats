"use strict";
// Executed by the Node children of one synthetic fixture run only. No argument
// strings, environment values, file contents or business data are written.
const fs=require("node:fs"),path=require("node:path");
const {createHash}=require("node:crypto");
if(process.env.CAMPUSEATS_NATIVE_RECEIPT && process.argv[1]) {
  let entry;
  try { entry=fs.realpathSync(require.resolve(path.resolve(process.argv[1]))); } catch {}
  if(entry) {
    const rs=fs.realpathSync(process.env.CAMPUSEATS_NATIVE_ROOT);
    const tool=fs.realpathSync(process.env.CAMPUSEATS_NATIVE_TOOL);
    const entries=new Map([
      [path.join(rs,"node_modules","cpu-features","buildcheck.js"),"cpu-features:install"],
      [path.join(rs,"node_modules","protobufjs","scripts","postinstall.js"),"protobufjs:postinstall"],
      [path.join(rs,"node_modules","ssh2","install.js"),"ssh2:install"],
      [path.join(tool,"node_modules","node-gyp","bin","node-gyp.js"),"locked-node-gyp"],
    ]);
    const kind=entries.get(entry);
    if(!kind && /(?:^|[\\/])node-gyp(?:[\\/]bin[\\/]node-gyp\.js|\.js)$/i.test(entry)) {
      throw Error("An unreviewed Node GYP executable was selected");
    }
    if(kind) {
      const role=process.env.npm_package_json ? path.basename(path.dirname(process.env.npm_package_json)):"";
      fs.appendFileSync(process.env.CAMPUSEATS_NATIVE_RECEIPT,JSON.stringify({kind,role,entrySha256:createHash("sha256").update(fs.readFileSync(entry)).digest("hex"),abi:process.versions.modules})+"\n");
    }
  }
}
