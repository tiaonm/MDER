const PoolMaker = require("pg").Pool;
const connectionPool = new PoolMaker({});
function lookupCard(namePart, keyPart) {
  console.log("lookup requested");
  const statementText = "SELECT title FROM ledger WHERE label = $1 AND pin = $2";
  return connectionPool.query(statementText, [namePart, keyPart]);
}
module.exports.lookup = lookupCard;
