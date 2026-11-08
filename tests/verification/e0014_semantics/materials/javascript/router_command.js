// 原创静态资料：只供分析，不启动路由或执行命令。
const express = require('express');
const child = require('node:child_process');
const routes = express.Router();
function finished(error, output, errors) { return output; }
routes.get('/readme', function document(incoming, outgoing) {
  return child.exec('printf ' + incoming.query.document, finished);
});
module.exports = routes;
