"use strict";

const bitcoin = require("bitcoinjs-lib");
const ecc = require("tiny-secp256k1");
const { ECPairFactory } = require("ecpair");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const readline = require("readline");

bitcoin.initEccLib(ecc);

const ECPair = ECPairFactory(ecc);
const NETWORK = bitcoin.networks.bitcoin;
const NETWORK_ID = "bitcoin";

const KEYSTORE_PATH = path.join(__dirname, "btc-signing-keystore.json");

function askHiddenPassword(prompt) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) {
      reject(new Error("Run this script in a terminal"));
      return;
    }

    process.stdout.write(prompt);
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding("utf8");

    let password = "";

    function cleanup() {
      process.stdin.setRawMode(false);
      process.stdin.pause();
      process.stdin.removeListener("data", onData);
      process.stdout.write("\n");
    }

    function onData(char) {
      if (char === "\u0003") {
        cleanup();
        reject(new Error("Cancelled"));
        return;
      }

      if (char === "\r" || char === "\n") {
        cleanup();
        resolve(password);
        return;
      }

      if (char === "\u007f" || char === "\b") {
        password = password.slice(0, -1);
        return;
      }

      password += char;
    }

    process.stdin.on("data", onData);
  });
}

function encryptWIF(wif, password) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(password, salt, 32);

  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([
    cipher.update(wif, "utf8"),
    cipher.final()
  ]);

  return {
    version: 1,
    network: NETWORK_ID,
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
    authTag: cipher.getAuthTag().toString("hex"),
    encryptedWIF: encrypted.toString("hex")
  };
}

function decryptWIF(data, password) {
  if (data.network !== NETWORK_ID) {
    throw new Error("Keystore network is not Bitcoin mainnet");
  }

  const key = crypto.scryptSync(
    password,
    Buffer.from(data.salt, "hex"),
    32
  );

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(data.iv, "hex")
  );

  decipher.setAuthTag(Buffer.from(data.authTag, "hex"));

  return Buffer.concat([
    decipher.update(Buffer.from(data.encryptedWIF, "hex")),
    decipher.final()
  ]).toString("utf8");
}

function getPublicInfo(keyPair) {
  const payment = bitcoin.payments.p2wpkh({
    pubkey: Buffer.from(keyPair.publicKey),
    network: NETWORK
  });

  if (!payment.address) {
    throw new Error("Could not derive Bitcoin address");
  }

  return {
    networkId: NETWORK_ID,
    address: payment.address,
    publicKey: Buffer.from(keyPair.publicKey).toString("hex")
  };
}

async function unlockOrCreateBTC(password) {
  let keyPair;
  let created = false;

  if (fs.existsSync(KEYSTORE_PATH)) {
    const keystore = JSON.parse(
      fs.readFileSync(KEYSTORE_PATH, "utf8")
    );

    const wif = decryptWIF(keystore, password);
    keyPair = ECPair.fromWIF(wif, NETWORK);
  } else {
    keyPair = ECPair.makeRandom({ network: NETWORK });

    const keystore = encryptWIF(keyPair.toWIF(), password);

    fs.writeFileSync(
      KEYSTORE_PATH,
      JSON.stringify(keystore, null, 2),
      { mode: 0o600, flag: "wx" }
    );

    created = true;
  }

  return {
    keyPair,
    created,
    ...getPublicInfo(keyPair)
  };
}

async function signBitcoin({ psbtBase64, password }) {
  if (!psbtBase64 || typeof psbtBase64 !== "string") {
    throw new Error("Bitcoin PSBT is missing");
  }

  const keystore = JSON.parse(
    fs.readFileSync(KEYSTORE_PATH, "utf8")
  );

  const wif = decryptWIF(keystore, password);
  const keyPair = ECPair.fromWIF(wif, NETWORK);

  const psbt = bitcoin.Psbt.fromBase64(psbtBase64, {
    network: NETWORK
  });

  if (psbt.inputCount < 1 || psbt.txOutputs.length < 1) {
    throw new Error("Bitcoin PSBT must contain inputs and outputs");
  }

  psbt.signAllInputs(keyPair);
  psbt.finalizeAllInputs();

  const transaction = psbt.extractTransaction();

  return {
    ...getPublicInfo(keyPair),
    rawTransaction: transaction.toHex(),
    txid: transaction.getId(),
    status: "signed"
  };
}

async function main() {
  const password = await askHiddenPassword("BTC keystore password: ");

  if (password.length < 12) {
    throw new Error("Password must contain at least 12 characters");
  }

  const wallet = await unlockOrCreateBTC(password);

  console.log(wallet.created
    ? "New BTC signing key created."
    : "Existing BTC signing key unlocked.");

  console.log("BTC address:", wallet.address);
  console.log("BTC public key:", wallet.publicKey);
  console.log("Keystore file:", KEYSTORE_PATH);
}

if (require.main === module) {
  main().catch((error) => {
    console.error("BTC error:", error.message);
    process.exitCode = 1;
  });
}

module.exports = {
  unlockOrCreateBTC,
  signBitcoin
};