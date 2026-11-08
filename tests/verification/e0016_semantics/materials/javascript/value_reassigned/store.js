const PoolMaker = require("pg").Pool;
const connectionPool = new PoolMaker({});
function lookupCard(namePart, keyPart) {
  console.log("lookup requested");
  const statementText = "SELECT title FROM ledger WHERE label = '" + namePart + "' AND pin = '" + keyPart + "'";
  return connectionPool.query(statementText);
}
module.exports.lookup = lookupCard;
