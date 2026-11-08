const express = require("express");
const models = require("./config");
const routes = express.Router();
function report(incoming, outgoing) {
  const value = incoming.query.label;
  const text = "SELECT ? AS label";
  const options = {replacements: [value]};
  return models.connection.query(text, options);
}
routes.post("/report", report);
