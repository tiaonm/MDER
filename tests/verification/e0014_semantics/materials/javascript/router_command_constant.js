// 原创正常对照：虽有Router关系，但命令文本没有外部来源。
const express = require('express');
const child = require('node:child_process');
const routes = express.Router();
routes.get('/readme', function document(incoming, outgoing) {
  return child.exec('printf readme');
});
module.exports = routes;
