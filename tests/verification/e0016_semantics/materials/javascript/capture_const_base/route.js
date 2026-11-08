// 原创良性作者资料：只供静态分析，不启动Web或读取文件。
const web = require('express');
const directoryOps = require('node:path');
const storage = require('node:fs');
const baseRoot = directoryOps.join(__dirname, 'assets', 'records');
const ledger = web.Router();
ledger.get('/record-preview', (message, view) => {
  const requestedName = message.query.asset || '';
  const selectedPath = directoryOps.join(baseRoot, requestedName);
  storage.readFile(selectedPath, (problem, bytes) => {
    if (problem) return view.status(404).end();
    return view.send(bytes);
  });
});
module.exports = ledger;
