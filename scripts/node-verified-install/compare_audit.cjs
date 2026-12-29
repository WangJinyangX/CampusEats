"use strict";
const fs=require("node:fs"),assert=require("node:assert/strict"),{isDeepStrictEqual}=require("node:util");
function compare(a,b){assert.equal(a.auditReportVersion,2);assert.equal(b.auditReportVersion,2);assert(a.metadata?.vulnerabilities&&a.metadata.dependencies,"Missing original audit totals");assert(!a.error&&!b.error);assert(isDeepStrictEqual(a,b),"Raw official advisory reports disagree; preserve both and inspect");}
if(require.main===module){const [a,b]=process.argv.slice(2).map(p=>JSON.parse(fs.readFileSync(p)));compare(a,b);console.log("Unmodified advisory audit reports agree in full.");}
module.exports={compare};
