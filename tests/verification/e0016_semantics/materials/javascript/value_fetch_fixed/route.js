const mount = require("express").Router();
async function retrieveDocument(requestPacket, replyPacket) {
  {
    const destination = "https://documents.invalid/fixed";
    console.log(destination);
    return await fetch(destination, { headers: { Label: requestPacket.body.clientLabel }, signal: AbortSignal.timeout(1200) });
  }
}
mount.post("/document/remote", retrieveDocument);
module.exports = mount;
