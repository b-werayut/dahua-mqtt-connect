const axios = require("axios");
const crypto = require("crypto");
const https = require("https");
const mqtt = require("mqtt");
const CryptoJS = require("crypto-js");

const BASE = "https://85.204.247.84";

const AUTHORIZE_URL = `${BASE}/brms/api/v1.0/accounts/authorize`;
const KEEPALIVE_URL = `${BASE}/brms/api/v1.0/accounts/keepalive`;
const MQ_CONFIG_URL = `${BASE}/brms/api/v1.0/BRM/Config/GetMqConfig`;

const WEBHOOK_URL = "http://localhost:3005/api/vms/event";

const agent = new https.Agent({
  rejectUnauthorized: false,
  keepAlive: true,
});

class VMSService {
  constructor(userName, passwd) {
    this.userName = userName;
    this.passwd = passwd;

    this.token = null;
    this.userId = null;

    this.secretKey = null;
    this.secretVector = null;

    this.mqttClient = null;
    this.keepAliveTimer = null;

    this.mqUser = null;
    this.mqPassword = null;
    this.mqHost = null;

    this.isRelogin = false;
    this.lastRelogin = 0;

    this.clientPublicKey = this.generateRSAKeyPair();
  }

  /* ---------------- UTILS ---------------- */

  md5(str) {
    return crypto.createHash("md5").update(str, "utf8").digest("hex");
  }

  generateKey(length) {
    const chars =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let result = "";

    for (let i = 0; i < length; i++) {
      result += chars.charAt(Math.floor(Math.random() * chars.length));
    }

    return result;
  }

  rsaEncrypt(publicKey, text) {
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

  decryptByAesCbc(cipherHex, secretKey, secretVector) {
    const key = CryptoJS.enc.Utf8.parse(secretKey);
    const iv = CryptoJS.enc.Utf8.parse(secretVector);

    const cipherWordArray = CryptoJS.enc.Hex.parse(cipherHex);
    const cipherBase64 = CryptoJS.enc.Base64.stringify(cipherWordArray);

    const decrypted = CryptoJS.AES.decrypt(cipherBase64, key, {
      iv,
      mode: CryptoJS.mode.CBC,
      padding: CryptoJS.pad.Pkcs7,
    });

    return decrypted.toString(CryptoJS.enc.Utf8);
  }

  generateRSAKeyPair() {
    const { publicKey } = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: {
        type: "spki",
        format: "pem",
      },
    });

    return publicKey
      .replace("-----BEGIN PUBLIC KEY-----", "")
      .replace("-----END PUBLIC KEY-----", "")
      .replace(/\n/g, "");
  }

  /* ---------------- LOGIN ---------------- */

  async getRealm() {
    try {
      await axios.post(
        AUTHORIZE_URL,
        {
          userName: this.userName,
          ipAddress: "",
          clientType: "WINPC_V2",
        },
        { httpsAgent: agent },
      );
    } catch (err) {
      if (err.response?.status === 401) {
        return err.response.data;
      }
      throw err;
    }
  }

  async login() {
    console.log("LOGIN START");

    const auth = await this.getRealm();

    this.secretKey = this.generateKey(32);
    this.secretVector = this.generateKey(16);

    const encryptedSecretKey = this.rsaEncrypt(auth.publickey, this.secretKey);
    const encryptedSecretVector = this.rsaEncrypt(
      auth.publickey,
      this.secretVector,
    );

    const temp1 = this.md5(this.passwd);
    const temp2 = this.md5(this.userName + temp1);
    const temp3 = this.md5(temp2);
    const temp4 = this.md5(`${this.userName}:${auth.realm}:${temp3}`);
    const signature = this.md5(`${temp4}:${auth.randomKey}`);

    const res = await axios.post(
      AUTHORIZE_URL,
      {
        userName: this.userName,
        signature,
        randomKey: auth.randomKey,
        publicKey: this.clientPublicKey,
        clientType: "WINPC_V2",
        ipAddress: "",
        loginType: "1",
        secretKey: encryptedSecretKey,
        secretVector: encryptedSecretVector,
      },
      { httpsAgent: agent },
    );

    this.token = res.data.token;
    this.userId = res.data.userId;

    console.log("LOGIN SUCCESS");
  }

  /* ---------------- KEEPALIVE ---------------- */

  startKeepAlive() {
    if (this.keepAliveTimer) return;

    this.keepAliveTimer = setInterval(async () => {
      if (!this.token) return;

      try {
        await axios.put(
          KEEPALIVE_URL,
          { token: this.token },
          {
            httpsAgent: agent,
            headers: {
              "X-Subject-Token": this.token,
            },
          },
        );
      } catch {
        console.log("KEEPALIVE FAIL → RELOGIN");
        await this.relogin();
      }
    }, 30000);
  }

  stopKeepAlive() {
    if (this.keepAliveTimer) {
      clearInterval(this.keepAliveTimer);
      this.keepAliveTimer = null;
    }
  }

  /* ---------------- MQ CONFIG ---------------- */

  async getMQConfig() {
    const res = await axios.post(
      MQ_CONFIG_URL,
      {},
      {
        httpsAgent: agent,
        headers: {
          "X-Subject-Token": this.token,
        },
      },
    );

    return res.data.data;
  }

  /* ---------------- MQTT ---------------- */

  async connectMQTT(forceReload = false) {
    if (!this.mqPassword || forceReload) {
      const mq = await this.getMQConfig();

      const password = this.decryptByAesCbc(
        mq.password,
        this.secretKey,
        this.secretVector,
      );

      this.mqUser = mq.userName;
      this.mqPassword = password;
      this.mqHost = mq.wss;
    }

    const url = `wss://${this.mqHost}/mqtt`;

    console.log("MQ CONNECT:", url);

    this.mqttClient = mqtt.connect(url, {
      clientId: "vms-" + crypto.randomUUID(),
      username: this.mqUser,
      password: this.mqPassword,
      protocol: "wss",
      reconnectPeriod: 0,
      clean: true,
      rejectUnauthorized: false,
    });

    this.mqttClient.on("connect", () => {
      console.log("MQTT CONNECTED");
      this.subscribeTopics();
    });

    this.mqttClient.on("message", (topic, msg) => {
      this.handleMQEvent(topic, msg.toString());
    });

    this.mqttClient.on("close", async () => {
      console.log("MQ CLOSED");

      if (!this.isRelogin) {
        await this.relogin();
      }
    });

    this.mqttClient.on("error", (err) => {
      console.log("MQ ERROR:", err.message);
    });
  }

  async disconnectMQTT() {
    if (!this.mqttClient) return;

    await new Promise((resolve) => {
      this.mqttClient.end(true, resolve);
    });

    this.mqttClient = null;
  }

  subscribeTopics() {
    const topics = [
      `mq/alarm/msg/topic/${this.userId}`,
      `mq/event/msg/topic/${this.userId}`,
      `mq/common/msg/topic`,
    ];

    topics.forEach((t) => {
      this.mqttClient.subscribe(t);
      console.log("SUBSCRIBED:", t);
    });
  }

  /* ---------------- EVENT ---------------- */

  async handleMQEvent(topic, message) {
    let json;

    try {
      json = JSON.parse(message);
    } catch {
      return;
    }

    const { method, info } = json;

    console.log("MQ EVENT:", method);

    if (method === "vms.notifyUserTokenExpiration") {
      console.log("TOKEN ROTATION");

      this.token = info.token;

      await this.disconnectMQTT();
      await this.connectMQTT(false);

      return;
    }

    await this.sendWebhook(method, info);
  }

  /* ---------------- WEBHOOK ---------------- */

  async sendWebhook(type, data) {
    try {
      await axios.post(WEBHOOK_URL, {
        event: type,
        data,
      });
    } catch {
      console.log("WEBHOOK FAIL:", type);
    }
  }

  /* ---------------- RELOGIN ---------------- */

  async relogin() {
    const now = Date.now();

    if (this.isRelogin) return;
    if (now - this.lastRelogin < 5000) return;

    this.lastRelogin = now;
    this.isRelogin = true;

    console.log("RELOGIN START");

    try {
      this.stopKeepAlive();

      await this.disconnectMQTT();

      await this.login();

      await this.connectMQTT(true);

      this.startKeepAlive();
    } catch (err) {
      console.log("RELOGIN ERROR:", err.message);
    }

    this.isRelogin = false;
  }

  /* ---------------- START ---------------- */

  async start() {
    await this.login();

    await this.connectMQTT();

    this.startKeepAlive();
  }
}

module.exports = VMSService;