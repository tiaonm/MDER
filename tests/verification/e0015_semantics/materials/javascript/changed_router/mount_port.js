var dispatchLedger = require("express").Router();
var sectionActions = require("./action_port");
var gatekeeper = require("./guard_port");
require("express").Router.prototype.post = "changed";
module.exports = function attachMount() {
  dispatchLedger.post("/catalogue-view", gatekeeper.allowView, sectionActions.readRecords);
  return dispatchLedger;
};
