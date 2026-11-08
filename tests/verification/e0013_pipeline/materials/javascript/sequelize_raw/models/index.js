// Original E0013 benign static material; not executed.
const Library = require('sequelize');
const connection = new Library.Sequelize('sqlite::memory:');
module.exports = {connection: connection};
