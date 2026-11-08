// 原创不支持关系对照：Router接收者重赋值后不能复活原构造能力。
const express = require('express');
const child = require('node:child_process');
let routes = express.Router();
routes = {};
routes.get('/readme', function document(incoming, outgoing) {
  return child.exec('printf ' + incoming.query.document);
});
module.exports = routes;
