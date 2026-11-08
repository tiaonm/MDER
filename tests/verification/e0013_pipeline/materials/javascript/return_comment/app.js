// Original E0013 benign static material; not executed.
const express = require('express');
const fs = require('fs');
const helper = require('./helper');
const app = express();
app.get('/readme', function (incoming, outgoing) {
    return fs.readFileSync(helper.keep(incoming.query.document));
});
