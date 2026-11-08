// 原创不支持关系对照：参数遮蔽外部express导入，不能凭拼写恢复身份。
const express = require('express');
const child = require('node:child_process');
function assemble(express) {
  const routes = express.Router();
  routes.get('/readme', function document(incoming, outgoing) {
    return child.exec('printf ' + incoming.query.document);
  });
  return routes;
}
module.exports = assemble;
