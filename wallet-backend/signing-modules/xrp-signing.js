"use strict";

// XRP keystore + address + transaction signing.
// This file signs locally; it does NOT submit transactions.

const { Wallet } = require("xrpl");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const NETWORK_ID = "xrp";
const KEYSTORE_PATH = path.join(__dirname, "xrp-signing-keystore.json");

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

function encryptSeed(seed, password) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(password, salt, 32);

  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([
    cipher.update(seed, "utf8"),
    cipher.final()
  ]);

  return {
    version: 1,
    network: NETWORK_ID,
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
    authTag: cipher.getAuthTag().toString("hex"),
    encryptedSeed: encrypted.toString("hex")
  };
}

function decryptSeed(data, password) {
  if (data.network !== NETWORK_ID) {
    throw new Error("Keystore network is not XRP");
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
    decipher.update(Buffer.from(data.encryptedSeed, "hex")),
    decipher.final()
  ]).toString("utf8");
}

function walletFromSeed(seed) {
  return Wallet.fromSeed(seed);
}

async function unlockOrCreateXrp(password) {
  let wallet;
  let created = false;

  if (fs.existsSync(KEYSTORE_PATH)) {
    const keystore = JSON.parse(
      fs.readFileSync(KEYSTORE_PATH, "utf8")
    );

    const seed = decryptSeed(keystore, password);
    wallet = walletFromSeed(seed);
  } else {
    wallet = Wallet.generate();

    const keystore = encryptSeed(wallet.seed, password);

    fs.writeFileSync(
      KEYSTORE_PATH,
      JSON.stringify(keystore, null, 2),
      { mode: 0o600, flag: "wx" }
    );

    created = true;
  }

  return {
    wallet,
    created,
    networkId: NETWORK_ID,
    address: wallet.address,
    publicKey: wallet.publicKey
  };
}

/**
 * Sign a prepared XRP Ledger transaction using the encrypted keystore.
 * The password unlocks the local keystore.
 * This function does not submit the transaction.
 */
async function signXrp({ transaction, password }) {
  if (!transaction || typeof transaction !== "object") {
    throw new Error("XRP unsigned transaction is missing");
  }

  if (typeof password !== "string" || !password) {
    throw new Error("XRP keystore password is missing");
  }

  let wallet;

  try {
    const keystore = JSON.parse(
      fs.readFileSync(KEYSTORE_PATH, "utf8")
    );

    const seed = decryptSeed(keystore, password);
    wallet = walletFromSeed(seed);
  } catch {
    throw new Error("Could not unlock XRP keystore; check password and file");
  }

  let signed;

  try {
    signed = wallet.sign(transaction);
  } catch {
    throw new Error("XRP transaction signing failed");
  }

  if (!signed || typeof signed.tx_blob !== "string" || !signed.tx_blob) {
    throw new Error("XRP signed transaction blob was not created");
  }

  return {
    networkId: NETWORK_ID,
    address: wallet.address,
    signedTransaction: signed.tx_blob,
    txHash: signed.hash,
    status: "signed"
  };
}

async function main() {
  let password;

  if (fs.existsSync(KEYSTORE_PATH)) {
    password = await askHiddenPassword("XRP keystore password: ");
  } else {
    password = await askHiddenPassword(
      "Create XRP keystore password: "
    );

    if (password.length < 12) {
      throw new Error("Password must contain at least 12 characters");
    }

    const repeatPassword = await askHiddenPassword(
      "Repeat XRP keystore password: "
    );

    if (password !== repeatPassword) {
      throw new Error("Passwords do not match");
    }
  }

  const wallet = await unlockOrCreateXrp(password);

  console.log(
    wallet.created
      ? "New XRP signing key created."
      : "Existing XRP signing key unlocked."
  );

  console.log("XRP address:", wallet.address);
  console.log("XRP public key:", wallet.publicKey);
  console.log("Keystore file:", KEYSTORE_PATH);
}

if (require.main === module) {
  main().catch((error) => {
    console.error("XRP error:", error.message);
    process.exitCode = 1;
  });
}

module.exports = {
  unlockOrCreateXrp,
  signXrp
};