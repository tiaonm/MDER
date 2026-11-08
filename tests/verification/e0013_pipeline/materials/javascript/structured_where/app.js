// Original E0013 benign static material; not executed.
const express = require('express');
const callbacks = require('./handler');
const app = express();
app.get('/records', callbacks.handler);
