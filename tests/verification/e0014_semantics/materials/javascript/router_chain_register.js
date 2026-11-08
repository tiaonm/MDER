// 原创静态资料：登记在导出的外层函数内；不启动应用或调用此函数。
const express = require('express');
const handlers = require('./router_chain_handlers');
const middleware = require('./router_chain_middleware');
module.exports = function register(application) {
  const routes = express.Router();
  routes.get('/readme', middleware.observe, handlers.finish);
  routes.post('/fault', middleware.onError);
  return routes;
};
