// 原创不支持关系对照：普通同名对象不能授予HTTP身份。
const child = require('node:child_process');
const routes = {};
routes.get('/readme', function document(incoming, outgoing) {
  return child.exec('printf ' + incoming.query.document);
});
module.exports = routes;
