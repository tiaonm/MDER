var constructMount = require("express").Router;
var dispatchLedger = constructMount();
var sectionActions = require("./action_port");
var gatekeeper = require("./guard_port");
module.exports = function attachMount() {
  dispatchLedger.post("/catalogue-view", gatekeeper.allowView, sectionActions.readRecords);
  return dispatchLedger;
};
