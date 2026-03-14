const express = require("express");
const app = express();
const morgan = require("morgan");
const axios = require("axios");
const crypto = require("crypto");
const https = require("https");
const { mqLogin } = require("./Controller/mqtt_login");

const PORT = 3005;

app.use(morgan("dev"));
app.use(express.json());

app.post("/api/login", login);
app.post("/api/mqtt", mqLogin);

async function login(req, res) {
  try {
    const { userName, passwd } = req.body;
    console.log("User:", userName);

    const ENDPOINT = "https://85.204.247.84/brms/api/v1.0/accounts/authorize";
    const KEEPALIVE_ENDPOINT =
      "https://85.204.247.84/brms/api/v1.0/accounts/keepalive";

    const agent = new https.Agent({
      rejectUnauthorized: false,
    });

    // =========================
    // STEP 1 → ขอ realm + randomKey
    // =========================
    let realm, randomKey, publicKey;

    try {
      await axios.post(
        ENDPOINT,
        {
          userName,
          ipAddress: "",
          clientType: "WINPC_V2",
        },
        {
          httpsAgent: agent,
          headers: {
            "Content-Type": "application/json",
          },
        },
      );
    } catch (err) {
      console.log("STEP1 RESPONSE:", err.response?.data);

      if (err.response?.status === 401) {
        realm = err.response.data.realm;
        randomKey = err.response.data.randomKey;
        publicKey = err.response.data.publickey;
      } else {
        throw err;
      }
    }

    if (!realm || !randomKey) {
      return res.status(500).json({
        message: "Failed to get realm or randomKey",
      });
    }

    // =========================
    // STEP 2 → สร้าง signature
    // =========================
    function md5(str) {
      return crypto.createHash("md5").update(str, "utf8").digest("hex");
    }

    const temp1 = md5(passwd);
    const temp2 = md5(userName + temp1);
    const temp3 = md5(temp2);
    const temp4 = md5(`${userName}:${realm}:${temp3}`);
    const signature = md5(`${temp4}:${randomKey}`);

    // =========================
    // STEP 3 → Login ด้วย signature
    // =========================
    const loginResponse = await axios.post(
      ENDPOINT,
      {
        userName,
        signature,
        randomKey,
        publicKey,
        clientType: "WINPC_V2",
        ipAddress: "",
        loginType: "1",
      },
      {
        httpsAgent: agent,
        headers: {
          "Content-Type": "application/json",
        },
      },
    );

    const TOKEN = loginResponse?.data?.token;

    if (!TOKEN) {
      return res.status(500).json({
        message: "Login success but token missing",
        data: loginResponse.data,
      });
    }

    console.log("TOKEN:", TOKEN);

    // =========================
    // STEP 4 → Keepalive
    // =========================
    const keepaliveResponse = await axios.put(
      KEEPALIVE_ENDPOINT,
      {
        token: TOKEN
      },
      {
        httpsAgent: agent,
        headers: {
          "Content-Type": "application/json",
          "X-Subject-Token": TOKEN,
        },
      },
    );

    const KEEPALIVE_TOKEN = keepaliveResponse?.data?.data?.token;

    console.log("KEEPALIVE_TOKEN:", KEEPALIVE_TOKEN);

    return res.json({
      loginToken: TOKEN,
      loginResponse: loginResponse?.data,
      keepaliveToken: KEEPALIVE_TOKEN,
      keepaliveData: keepaliveResponse.data,
    });
  } catch (err) {
    console.log("LOGIN ERROR:", err.response?.data || err.message);

    return res.status(500).json({
      error: err.response?.data || err.message,
    });
  }
}

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
