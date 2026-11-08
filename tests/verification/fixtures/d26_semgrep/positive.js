// Static rule examples only; never execute as a service or application.
const child_process = require('child_process');
const crypto = require('crypto');
function queryExample(req, collection) {
  const query = req.body;
  // ruleid: JS.NOSQL.INPUT-001
  return collection.findOne(query);
}
function processExample(req) {
  const command = req.query.command;
  // ruleid: JS.PROCESS.SHELL-001
  return child_process.exec(command);
}
function digestExample(data) {
  // ruleid: JS.CRYPTO.WEAK-001
  return crypto.createHash('md5').update(data).digest('hex');
}
// ruleid: JS.TLS.VERIFY-001
const tlsOptions = {rejectUnauthorized: false};
