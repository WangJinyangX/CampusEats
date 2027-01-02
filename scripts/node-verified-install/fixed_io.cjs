// Bind validation and use to one opened file, not to two path lookups.
"use strict";
const fs=require("node:fs");
const assert=require("node:assert/strict");

function readFixedRegular(filename) {
  const fd=fs.openSync(filename,fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const handle=fs.fstatSync(fd,{bigint:true});
    const entry=fs.lstatSync(filename,{bigint:true});
    // On Windows O_NOFOLLOW may not exist. Prove both identities and the canonical path
    // after opening, then consume the same handle. Do not reopen the pathname.
    assert(handle.isFile() && entry.isFile() && entry.ino===handle.ino && entry.dev===handle.dev
      && fs.realpathSync(filename)===filename,"Invalid first-party source member");
    return fs.readFileSync(fd);
  } finally { fs.closeSync(fd); }
}

async function withExclusiveReceipt(filename,action) {
  const fd=fs.openSync(filename,"wx",0o600);
  try { return await action(fd); }
  finally { fs.closeSync(fd); } // An incomplete receipt cannot pass its required JSON schema.
}
module.exports={readFixedRegular,withExclusiveReceipt};
