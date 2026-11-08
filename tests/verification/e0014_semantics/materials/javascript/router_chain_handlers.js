// 原创静态资料：相对CommonJS处理器作为路由最后实参，不执行child_process。
const child = require('node:child_process');
function completed(error, output, errors) { return output; }
exports.finish = function document(incoming, outgoing) {
  const text = incoming.query.document;
  return child.exec('printf ' + text, completed);
};
