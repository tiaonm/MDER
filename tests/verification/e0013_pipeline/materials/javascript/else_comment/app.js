// Original E0013 benign static material; not executed.
const express = require('express');
const fs = require('fs');
const app = express();
app.get('/readme', function (incoming, outgoing) {
    if (incoming.query.mode === 'ready') { return 'ready'; }
    else { return /* ordinary explanation */ fs.readFileSync(incoming.query.document); }
});
