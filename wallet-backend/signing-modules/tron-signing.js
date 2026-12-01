"use strict";

// TRON key store + address + transaction signing.
// This file signs locally; it does NOT broadcast transactions.

const TronWebPackage = require("tronweb");
const TronWeb = TronWebPackage.TronWeb || TronWebPackage;

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const NETWORK_ID = "tron";
const KEYSTORE_PATH = path.join(__dirname, "tron-signing-keystore.json");

const tronWeb = new TronWeb({
  fullHost: "https://api.trongrid.io"
});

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

function encryptPrivateKey(privateKey, password) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(password, salt, 32);

  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);

  const encrypted = Buffer.concat([
    cipher.update(privateKey, "utf8"),
    cipher.final()
  ]);

  return {
    version: 1,
    network: NETWORK_ID,
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
    authTag: cipher.getAuthTag().toString("hex"),
    encryptedPrivateKey: encrypted.toString("hex")
  };
}

function decryptPrivateKey(data, password) {
  if (data.network !== NETWORK_ID) {
    throw new Error("Keystore network is not TRON");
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
    decipher.update(Buffer.from(data.encryptedPrivateKey, "hex")),
    decipher.final()
  ]).toString("utf8");
}

function getAddress(privateKey) {
  const address = tronWeb.address.fromPrivateKey(privateKey);

  if (!address) {
    throw new Error("Could not derive TRON address");
  }

  return address;
}

async function unlockOrCreateTron(password) {
  let privateKey;
  let created = false;

  if (fs.existsSync(KEYSTORE_PATH)) {
    const keystore = JSON.parse(
      fs.readFileSync(KEYSTORE_PATH, "utf8")
    );

    privateKey = decryptPrivateKey(keystore, password);
  } else {
    const account = await tronWeb.createAccount();
    privateKey = account.privateKey;

    const keystore = encryptPrivateKey(privateKey, password);

    fs.writeFileSync(
      KEYSTORE_PATH,
      JSON.stringify(keystore, null, 2),
      { mode: 0o600, flag: "wx" }
    );

    created = true;
  }

  return {
    privateKey,
    created,
    networkId: NETWORK_ID,
    address: getAddress(privateKey)
  };
}

/**
 * Sign a prepared TRON transaction using the encrypted keystore.
 * The password unlocks the local keystore.
 * This function does not broadcast the transaction.
 */
async function signTron({ transaction, password }) {
  if (!transaction || typeof transaction !== "object") {
    throw new Error("TRON unsigned transaction is missing");
  }

  if (
    !transaction.raw_data ||
    !Array.isArray(transaction.raw_data.contract) ||
    transaction.raw_data.contract.length === 0
  ) {
    throw new Error("Invalid TRON transaction structure");
  }

  if (typeof password !== "string" || !password) {
    throw new Error("TRON keystore password is missing");
  }

  const keystore = JSON.parse(
    fs.readFileSync(KEYSTORE_PATH, "utf8")
  );

  const privateKey = decryptPrivateKey(keystore, password);

  let signedTransaction;

  try {
    signedTransaction = await tronWeb.trx.sign(
      transaction,
      privateKey
    );
  } catch {
    throw new Error("TRON transaction signing failed");
  }

  if (
    !signedTransaction ||
    !Array.isArray(signedTransaction.signature) ||
    signedTransaction.signature.length === 0
  ) {
    throw new Error("TRON transaction signature was not created");
  }

  return {
    networkId: NETWORK_ID,
    address: getAddress(privateKey),
    signedTransaction,
    txId: signedTransaction.txID || transaction.txID,
    status: "signed"
  };
}

async function main() {
  let password;

  if (fs.existsSync(KEYSTORE_PATH)) {
    password = await askHiddenPassword("TRON keystore password: ");
  } else {
    password = await askHiddenPassword(
      "Create TRON keystore password: "
    );

    if (password.length < 12) {
      throw new Error("Password must contain at least 12 characters");
    }

    const repeatPassword = await askHiddenPassword(
      "Repeat TRON keystore password: "
    );

    if (password !== repeatPassword) {
      throw new Error("Passwords do not match");
    }
  }

  const wallet = await unlockOrCreateTron(password);

  console.log(
    wallet.created
      ? "New TRON signing key created."
      : "Existing TRON signing key unlocked."
  );

  console.log("TRON address:", wallet.address);
  console.log("Keystore file:", KEYSTORE_PATH);
}

if (require.main === module) {
  main().catch((error) => {
    console.error("TRON error:", error.message);
    process.exitCode = 1;
  });
}

module.exports = {
  unlockOrCreateTron,
  signTron
};