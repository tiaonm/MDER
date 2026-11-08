// 原创静态资料：真实Router关系与raw query文本槽，不连接数据库。
const express = require('express');
const Library = require('sequelize');
const connection = new Library('development');
const routes = express.Router();
routes.post('/readme', function document(incoming, outgoing) {
  const text = incoming.body.document;
  return connection.query('SELECT 1 AS ' + text, {logging: false});
});
module.exports = routes;
