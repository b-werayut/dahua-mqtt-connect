const express = require("express");
const morgan = require("morgan");
const VMSService = require("./Controller/mqtt_login");

const app = express();

app.use(express.json());
app.use(morgan("dev"));

let vms;

app.post("/api/mqtt", async (req, res) => {

  const { userName, passwd } = req.body;

  vms = new VMSService(userName, passwd);

  await vms.start();

  res.json({ status: "MQTT CONNECTED" });

});

app.post("/api/vms/event", (req, res) => {

  console.log("EVENT:", req.body);

  res.sendStatus(200);

});

app.listen(3005, () => {
  console.log("SERVER RUNNING 3005");
});