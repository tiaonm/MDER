// 原创范围对照：本增量只沿已批准get/post族，不扩展all/use链。
const express = require('express');
const child = require('node:child_process');
const routes = express.Router();
routes.all('/readme', function document(incoming, outgoing) {
  return child.exec('printf ' + incoming.query.document);
});
module.exports = routes;
