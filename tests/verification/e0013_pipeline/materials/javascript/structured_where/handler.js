// Original E0013 benign static material; not executed.
const models = require('./models');
exports.handler = function (incoming, outgoing) {
    return models.Record.findAll({where: {name: incoming.query.name}});
};
