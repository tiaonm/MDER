// 原创不支持关系对照：构造Router并不自动登记任意函数。
const express = require('express');
const child = require('node:child_process');
const routes = express.Router();
function document(incoming, outgoing) {
  return child.exec('printf ' + incoming.query.document);
}
module.exports = document;
