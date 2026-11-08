// Original E0013 benign static material; not executed.
const fs = require('fs');
fs.readFileSync = function (value) { return 'replacement'; };
exports.handler = function (incoming, outgoing) {
    return fs.readFileSync(incoming.query.document);
};
