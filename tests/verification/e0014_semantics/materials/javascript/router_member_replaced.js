// 原创不支持关系对照：被改写的get成员不是原Express登记接口。
const express = require('express');
const child = require('node:child_process');
const routes = express.Router();
routes.get = function ordinary() {};
routes.get('/readme', function document(incoming, outgoing) {
  return child.exec('printf ' + incoming.query.document);
});
module.exports = routes;
