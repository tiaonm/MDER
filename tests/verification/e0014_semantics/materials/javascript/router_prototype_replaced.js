// 原创不支持关系对照：构造器原型被替换，不承诺原路由行为。
const express = require('express');
const child = require('node:child_process');
express.Router.prototype.get = function ordinary() {};
const routes = express.Router();
routes.get('/readme', function document(incoming, outgoing) {
  return child.exec('printf ' + incoming.query.document);
});
module.exports = routes;
