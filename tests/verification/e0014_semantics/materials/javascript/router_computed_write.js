// 原创不支持关系对照：未知成员写入可能覆盖get，不猜唯一成员。
const express = require('express');
const child = require('node:child_process');
const routes = express.Router();
routes[chooseMember()] = function ordinary() {};
routes.get('/readme', function document(incoming, outgoing) {
  return child.exec('printf ' + incoming.query.document);
});
module.exports = routes;
