var ledgerMount = require("express").Router();
var viewerActions = require("./capsule_handler");
module.exports = function publishMount() {
  ledgerMount.post("/captions", viewerActions.present);
  return ledgerMount;
};
