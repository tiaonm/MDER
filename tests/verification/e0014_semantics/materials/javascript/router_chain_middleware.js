// 原创静态资料：普通三参数与错误四参数中间件的槽位不能混用。
const child = require('node:child_process');
exports.observe = function observe(context, response, next) {
  return next();
};
exports.onError = function report(error, incoming, outgoing, next) {
  return child.exec('printf ' + error.query.error_document);
};
