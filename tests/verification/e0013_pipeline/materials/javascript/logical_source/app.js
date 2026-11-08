// Original E0013 benign static material; not executed.
const express = require('express');
const fs = require('fs');
const app = express();
app.get('/readme', function (incoming, outgoing) {
    const selected = false || incoming.query.document;
    return fs.readFileSync(selected);
});
