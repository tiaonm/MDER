var repositoryBucket = require("./capsule_bundle");
module.exports.present = function(viewInput, viewOutput) {
  var piece = viewInput.body.caption;
  var statementText = "SELECT 1 AS " + piece;
  var queryOptions = {replacements: [piece]};
  return repositoryBucket.channel.query(statementText, queryOptions).then(function(resultSet) { return resultSet; });
};
