// 局部同名路径对象不继承外部包模型，不因熟悉的成员名扩大身份。
const web = require('express');
const directoryOps = require('node:path');
const storage = require('node:fs');
const baseRoot = directoryOps.join(__dirname, 'assets', 'records');
const ledger = web.Router();
ledger.get('/record-preview', (message, view) => {
  const directoryOps = message.locals;
  const selectedPath = directoryOps.join(baseRoot, message.query.asset);
  storage.readFile(selectedPath, (problem, bytes) => {
    if (problem) return view.status(404).end();
    return view.send(bytes);
  });
});
module.exports = ledger;
