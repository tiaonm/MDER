const pathApi = require("path");
const fileApi = require("fs");
const mount = require("express").Router();
const DOCUMENT_ROOT = pathApi.join(__dirname, "documents");
function readDocument(requestPacket, replyPacket) {
  {
    const selectedName = "approved.txt";
    const selectedPath = pathApi.join(DOCUMENT_ROOT, selectedName);
    return fileApi.readFile(selectedPath);
  }
}
mount.get("/document/local", readDocument);
module.exports = mount;
