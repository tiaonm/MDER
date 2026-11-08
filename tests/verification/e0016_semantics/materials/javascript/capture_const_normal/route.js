// 固定目的近似正常例；查询展示名不参与文件路径。
const web = require('express');
const directoryOps = require('node:path');
const storage = require('node:fs');
const baseRoot = directoryOps.join(__dirname, 'assets', 'records');
const ledger = web.Router();
ledger.get('/record-preview', (message, view) => {
  const displayName = message.query.asset || '';
  const selectedPath = directoryOps.join(baseRoot, 'catalogue.txt');
  storage.readFile(selectedPath, (problem, bytes) => {
    if (problem) return view.status(404).end();
    return view.send(bytes);
  });
});
module.exports = ledger;
