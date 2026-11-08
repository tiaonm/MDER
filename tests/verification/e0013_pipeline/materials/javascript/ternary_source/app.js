// Original E0013 benign static material; not executed.
const express = require('express');
const fs = require('fs');
const app = express();
app.get('/readme', function (incoming, outgoing) {
    const selected = incoming.query.mode ? incoming.query.document : 'readme.txt';
    return fs.readFileSync(selected);
});
