// Runs MCAI's documented Node verifier on test cases. Used only to cross-check
// the examiner's Python verifier. Usage: node node_verify.js <verifier.js> <cases.json>
const fs = require("fs");
const { verifyHarmonicExecutionRequest } = require(process.argv[2]);
const input = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const out = input.cases.map(c => {
  const r = verifyHarmonicExecutionRequest({ receiptHeader: c.header, receiptPublicKeyPem: input.pem,
    expectedService: c.service, execute: c.execute, now: new Date(c.now) });
  return { name: c.name, ok: r.ok, reason: r.reason || null };
});
const numbers = input.numbers.map(x => JSON.stringify(x));
process.stdout.write(JSON.stringify({ results: out, numbers }));
