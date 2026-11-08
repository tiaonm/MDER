var viewApplication = require("express")();
var attachCatalogue = require("./mount_port");
viewApplication.use("/documents", attachCatalogue());
