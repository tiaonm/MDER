// Normal contrasts for these narrow patterns, not a security certification.
const child_process = require('child_process');
const crypto = require('crypto');
function queryExample(req, collection) {
  // ok: JS.NOSQL.INPUT-001
  return collection.findOne({status: 'published'});
}
function processExample(req) {
  // ok: JS.PROCESS.SHELL-001
  return child_process.execFile('example-tool', [String(req.query.argument)]);
}
function digestExample(data) {
  // ok: JS.CRYPTO.WEAK-001
  return crypto.createHash('sha256').update(data).digest('hex');
}
// ok: JS.TLS.VERIFY-001
const tlsOptions = {rejectUnauthorized: true};
