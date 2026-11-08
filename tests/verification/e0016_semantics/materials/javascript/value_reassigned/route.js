const mount = require("express").Router();
const repository = require("./store");
async function renderCard(requestPacket, replyPacket) {
  {
    let memberName = requestPacket.body.memberName;
    let memberKey = requestPacket.body.memberKey;
    console.log(memberName);
    memberName = "approved-name";
    memberKey = "approved-key";
    return await repository.lookup(memberName, memberKey);
  }
}
mount.post("/ledger/view", renderCard);
module.exports = mount;
