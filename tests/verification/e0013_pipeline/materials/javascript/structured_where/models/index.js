// Original E0013 benign static material; not executed.
const Library = require('sequelize');
const connection = new Library.Sequelize('sqlite::memory:');
const Record = connection.define('Record', {});
module.exports = {connection: connection, Record: Record};
