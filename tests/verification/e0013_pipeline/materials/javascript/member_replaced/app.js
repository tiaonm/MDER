// Original E0013 benign static material; not executed.
const express = require('express');
const callbacks = require('./handlers');
const app = express();
app.get('/readme', callbacks.handler);
