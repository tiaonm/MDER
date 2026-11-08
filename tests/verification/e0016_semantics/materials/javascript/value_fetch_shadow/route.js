const mount = require("express").Router();
async function retrieveDocument(requestPacket, replyPacket, fetch) {
  {
    const destination = requestPacket.body.destination;
    console.log(destination);
    return await fetch(destination, { headers: { Label: requestPacket.body.clientLabel }, signal: AbortSignal.timeout(1200) });
  }
}
mount.post("/document/remote", retrieveDocument);
module.exports = mount;
