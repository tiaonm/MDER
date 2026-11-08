// Original E0013 benign static material; not executed.
const models = require('./models');
exports.handler = function (incoming, outgoing) {
    return models.connection.query('SELECT name FROM records WHERE name = ?', {replacements: [incoming.query.name]});
};
