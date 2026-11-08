const express = require("express");
const models = require("./config");
const routes = express.Router();
function report(incoming, outgoing) {
  const value = incoming.query.label;
  const text = "SELECT 1 AS " + value;
  const options = {replacements: [value]};
  return models.connection.query(text, options).then(function (rows) { return rows; });
}
routes.post("/report", report);
