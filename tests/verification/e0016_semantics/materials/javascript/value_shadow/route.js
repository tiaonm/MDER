const mount = require("express").Router();
const repository = require("./store");
async function renderCard(requestPacket, replyPacket, repository) {
  {
    let memberName = requestPacket.body.memberName;
    let memberKey = requestPacket.body.memberKey;
    console.log(memberName);
    return await repository.lookup(memberName, memberKey);
  }
}
mount.post("/ledger/view", renderCard);
module.exports = mount;
