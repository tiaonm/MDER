// 原创正常对照：绑定值不是SQL文本；资料不被执行。
const express = require('express');
const Library = require('sequelize');
const connection = new Library('development');
const routes = express.Router();
routes.post('/readme', function document(incoming, outgoing) {
  return connection.query('SELECT ? AS heading', {replacements: [incoming.body.document]});
});
module.exports = routes;
