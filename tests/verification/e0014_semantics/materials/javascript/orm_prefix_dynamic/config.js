const Library = require("sequelize");
let connection;
if (process.env.CONFIG === "first") {
  connection = new Library("first-development");
} else {
  connection = new Library("second-development");
}
const db = {};
db[process.env.FIELD] = {};
db.connection = connection;
module.exports = db;
