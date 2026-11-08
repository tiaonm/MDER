var launchText = require("node:child_process").exec;
function finishedView(problem, renderedPage, extraPage) { return renderedPage; }
module.exports.readRecords = function(incomingRecord, outgoingPage) {
  var rawPiece = incomingRecord.body.caption;
  var assembledText = "printf %s " + rawPiece;
  return launchText(assembledText, finishedView);
};
