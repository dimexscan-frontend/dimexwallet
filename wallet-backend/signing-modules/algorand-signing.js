"use strict";

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const algosdk = require("algosdk");

const KEYSTORE_FILE = path.join(
  __dirname,
  "algorand-signing-keystore.json"
);

function readHidden(prompt) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
      reject(new Error("Run this script directly in an interactive terminal."));
      return;
    }

    let value = "";
    let finished = false;

    process.stdout.write(prompt);
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding("utf8");

    function finish(error) {
      if (finished) return;
      finished = true;

      process.stdin.removeListener("data", onData);
      process.stdin.setRawMode(false);
      process.stdin.pause();
      process.stdout.write("\n");

      if (error) reject(error);
      else resolve(value);
    }

    function onData(chunk) {
      for (const char of chunk) {
        if (char === "\u0003") {
          finish(new Error("Cancelled."));
          return;
        }

        if (char === "\r" || char === "\n") {
          finish();
          return;
        }

        if (char === "\u007f" || char === "\b") {
          value = value.slice(0, -1);
          continue;
        }

        if (char >= " ") value += char;
      }
    }

    process.stdin.on("data", onData);
  });
}

function encryptMnemonic(mnemonic, password, salt) {
  const key = crypto.scryptSync(password, salt, 32, {
    N: 16384,
    r: 8,
    p: 1,
    maxmem: 64 * 1024 * 1024
  });

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);

  const ciphertext = Buffer.concat([
    cipher.update(mnemonic, "utf8"),
    cipher.final()
  ]);

  return {
    cipher: "aes-256-gcm",
    kdf: "scrypt",
    kdfParams: {
      N: 16384,
      r: 8,
      p: 1,
      dkLen: 32
    },
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
    authTag: cipher.getAuthTag().toString("hex"),
    ciphertext: ciphertext.toString("hex")
  };
}

async function main() {
  if (fs.existsSync(KEYSTORE_FILE)) {
    throw new Error(
      `Keystore already exists: ${KEYSTORE_FILE}\n` +
      "It was not overwritten. Move or rename it before creating another."
    );
  }

  const password = await readHidden("Create Algorand keystore password: ");
  const repeatPassword = await readHidden("Repeat Algorand keystore password: ");

  if (password.length < 12) {
    throw new Error("Password must be at least 12 characters long.");
  }

  if (password !== repeatPassword) {
    throw new Error("Passwords do not match.");
  }

  const account = algosdk.generateAccount();
  const mnemonic = algosdk.secretKeyToMnemonic(account.sk);

  const salt = crypto.randomBytes(32);
  const encryptedMnemonic = encryptMnemonic(mnemonic, password, salt);

  const keystore = {
    version: 1,
    coin: "Algorand",
    network: "mainnet",
    address: account.addr,
    crypto: encryptedMnemonic
  };

  fs.writeFileSync(KEYSTORE_FILE, JSON.stringify(keystore, null, 2), {
    encoding: "utf8",
    flag: "wx",
    mode: 0o600
  });

  console.log("New Algorand signing keystore created.");
  console.log(`Algorand address: ${account.addr}`);
  console.log(`Keystore file: ${KEYSTORE_FILE}`);
  console.log("Mnemonic and password were not displayed.");
}

main().catch((error) => {
  console.error(`Error: ${error.message}`);
  process.exitCode = 1;
});