const axios = require("axios");
const crypto = require("crypto");
const https = require("https");
const mqtt = require("mqtt");
const CryptoJS = require("crypto-js");

/* ---------------- CONFIG ---------------- */

const BASE = "https://85.204.247.84";

const AUTHORIZE_URL = `${BASE}/brms/api/v1.0/accounts/authorize`;
const KEEPALIVE_URL = `${BASE}/brms/api/v1.0/accounts/keepalive`;
const MQ_CONFIG_URL = `${BASE}/brms/api/v1.0/BRM/Config/GetMqConfig`;

const agent = new https.Agent({
  rejectUnauthorized: false,
});

/* ---------------- RSA KEY GENERATION ---------------- */

function generateRSAKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: {
      type: "spki",
      format: "pem",
    },
    privateKeyEncoding: {
      type: "pkcs8",
      format: "pem",
    },
  });

  const publicKeyFormatted = publicKey
    .replace("-----BEGIN PUBLIC KEY-----", "")
    .replace("-----END PUBLIC KEY-----", "")
    .replace(/\n/g, "");

  return {
    PUBLIC_KEY: publicKeyFormatted,
    PRIVATE_KEY: privateKey,
  };
}

const { PUBLIC_KEY } = generateRSAKeyPair();

/* ---------------- UTILS ---------------- */

function md5(str) {
  return crypto.createHash("md5").update(str, "utf8").digest("hex");
}

function generateKey(length) {
  const chars =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

  let result = "";

  for (let i = 0; i < length; i++) {
    result += chars.charAt(Math.floor(Math.random() * chars.length));
  }

  return result;
}

/* ---------------- RSA ENCRYPT ---------------- */

function rsaEncrypt(publicKey, text) {
  const buffer = Buffer.from(text);

  const encrypted = crypto.publicEncrypt(
    {
      key: `-----BEGIN PUBLIC KEY-----\n${publicKey}\n-----END PUBLIC KEY-----`,
      padding: crypto.constants.RSA_PKCS1_PADDING,
    },
    buffer,
  );

  return encrypted.toString("base64");
}

/* ---------------- AES DECRYPT (DSS decryptWithAES7) ---------------- */

function decryptByAesCbc(cipherHex, secretKey, secretVector) {
  const key = CryptoJS.enc.Utf8.parse(secretKey);
  const iv = CryptoJS.enc.Utf8.parse(secretVector);

  const cipherWordArray = CryptoJS.enc.Hex.parse(cipherHex);
  const cipherBase64 = CryptoJS.enc.Base64.stringify(cipherWordArray);

  const decrypted = CryptoJS.AES.decrypt(cipherBase64, key, {
    iv: iv,
    mode: CryptoJS.mode.CBC,
    padding: CryptoJS.pad.Pkcs7,
  });

  return decrypted.toString(CryptoJS.enc.Utf8);
}

/* ---------------- LOGIN STEP1 ---------------- */

async function getRealm(userName) {
  try {
    await axios.post(
      AUTHORIZE_URL,
      {
        userName,
        ipAddress: "",
        clientType: "WINPC_V2",
      },
      { httpsAgent: agent },
    );
  } catch (err) {
    if (err.response?.status === 401) {
      return err.response.data;
    }
  }

  throw new Error("Cannot get realm");
}

/* ---------------- LOGIN STEP2 ---------------- */

async function login(userName, passwd) {
  const auth = await getRealm(userName);

  const secretKey = generateKey(32);
  const secretVector = generateKey(16);

  const realm = auth.realm;
  const randomKey = auth.randomKey;
  const serverPublicKey = auth.publickey;

  const encryptedSecretKey = rsaEncrypt(serverPublicKey, secretKey);
  const encryptedSecretVector = rsaEncrypt(serverPublicKey, secretVector);

  const temp1 = md5(passwd);
  const temp2 = md5(userName + temp1);
  const temp3 = md5(temp2);
  const temp4 = md5(`${userName}:${realm}:${temp3}`);
  const signature = md5(`${temp4}:${randomKey}`);

  const res = await axios.post(
    AUTHORIZE_URL,
    {
      userName,
      signature,
      randomKey,
      publicKey: PUBLIC_KEY,
      clientType: "WINPC_V2",
      ipAddress: "",
      loginType: "1",
      secretKey: encryptedSecretKey,
      secretVector: encryptedSecretVector,
    },
    { httpsAgent: agent },
  );

  return {
    ...res.data,
    clientSecretKey: secretKey,
    clientSecretVector: secretVector,
  };
}

/* ---------------- KEEPALIVE ---------------- */

async function keepAlive(token) {
  await axios.put(
    KEEPALIVE_URL,
    { token },
    {
      httpsAgent: agent,
      headers: {
        "X-Subject-Token": token,
      },
    },
  );
}

/* ---------------- GET MQ CONFIG ---------------- */

async function getMQConfig(token) {
  const res = await axios.post(
    MQ_CONFIG_URL,
    {},
    {
      httpsAgent: agent,
      headers: {
        "X-Subject-Token": token,
      },
    },
  );

  return res.data.data;
}

/* ---------------- MQTT ---------------- */

function connectMQTT(url, username, password, userId) {
  const mqUrl = `wss://${url}/mqtt`;

  console.log("MQ URL:", mqUrl);

  const client = mqtt.connect(mqUrl, {
    clientId: "client-" + crypto.randomUUID(),
    username: username,
    password: password,
    protocol: "wss",
    rejectUnauthorized: false,
  });

  client.on("connect", () => {
    console.log("MQTT CONNECTED");

    const topics = [
      `mq/alarm/msg/topic/${userId}`,
      `mq/event/msg/topic/${userId}`,
      `mq/common/msg/topic`,
    ];

    topics.forEach((topic) => {
      client.subscribe(topic, (err, granted) => {
        if (err) {
          console.log("SUBSCRIBE ERROR:", topic, err);
        } else {
          console.log("SUBSCRIBED:", granted);
        }
      });
    });
  });

  client.on("message", (topic, message) => {
    const data = message.toString();

    try {
      const json = JSON.parse(data);

      console.log("MQ TOPIC:", topic);
      console.log("METHOD:", json.method);
      console.log("INFO:", json.info);

      if (json.method === "vms.notifyUserTokenExpiration") {
        const newToken = json.info.token;

        console.log("NEW TOKEN FROM MQ:", newToken);

        token = newToken;
      }
    } catch (err) {
      console.log("MQ RAW:", data);
    }
  });

  client.on("reconnect", () => {
    console.log("MQ RECONNECTING");
  });

  client.on("close", () => {
    console.log("MQ CONNECTION CLOSED");
  });

  client.on("error", (err) => {
    console.log("MQ ERROR:", err.message);
  });
}

/* ---------------- MAIN FLOW ---------------- */

exports.mqLogin = async (req, res) => {
  try {
    const { userName, passwd } = req.body;

    console.log("LOGIN:", userName);

    let loginRes = await login(userName, passwd);

    let token = loginRes.token;
    const userId = loginRes.userId;

    const secretKey = loginRes.clientSecretKey;
    const secretVector = loginRes.clientSecretVector;

    console.log("TOKEN:", token);
    console.log("SECRET KEY:", secretKey);
    console.log("SECRET VECTOR:", secretVector);

    await keepAlive(token);

    setInterval(() => keepAlive(token), 30000);

    const mq = await getMQConfig(token);

    console.log("MQ CONFIG:", mq);

    const mqPassword = decryptByAesCbc(mq.password, secretKey, secretVector);

    console.log("MQ PASSWORD:", mqPassword);
    console.log("User Id:", userId);

    connectMQTT(mq.wss, mq.userName, mqPassword, userId);

    /* refresh token every 25 minutes */

    setInterval(async () => {
      console.log("REFRESH TOKEN");

      loginRes = await login(userName, passwd);

      token = loginRes.token;
    }, 1500000);

    res.json({
      status: "connected",
    });
  } catch (err) {
    console.log(err.response?.data || err.message);

    res.status(500).json({
      error: err.message,
    });
  }
};
