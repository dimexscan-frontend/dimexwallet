"use strict";

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const bitcoin = require("bitcoinjs-lib");
const ecc = require("tiny-secp256k1");
const ECPairFactory = require("ecpair").ECPairFactory;

bitcoin.initEccLib(ecc);

const ECPair = ECPairFactory(ecc);

const DOGECOIN_NETWORK = {
  messagePrefix: "\x19Dogecoin Signed Message:\n",
  bech32: "doge",
  bip32: {
    public: 0x02facafd,
    private: 0x02fac398
  },
  pubKeyHash: 0x1e,
  scriptHash: 0x16,
  wif: 0x9e
};

const KEYSTORE_FILE = path.join(
  __dirname,
  "dogecoin-signing-keystore.json"
);

function readHidden(prompt) {
  return new Promise((resolve, reject) => {
    if (
      !process.stdin.isTTY ||
      typeof process.stdin.setRawMode !== "function"
    ) {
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

function encryptWif(wif, password, salt) {
  const key = crypto.scryptSync(password, salt, 32, {
    N: 16384,
    r: 8,
    p: 1,
    maxmem: 64 * 1024 * 1024
  });

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);

  const ciphertext = Buffer.concat([
    cipher.update(wif, "utf8"),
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

  const password = await readHidden("Create Dogecoin keystore password: ");
  const repeatPassword = await readHidden("Repeat Dogecoin keystore password: ");

  if (password.length < 12) {
    throw new Error("Password must be at least 12 characters long.");
  }

  if (password !== repeatPassword) {
    throw new Error("Passwords do not match.");
  }

  const keyPair = ECPair.makeRandom({
    network: DOGECOIN_NETWORK
  });

  const payment = bitcoin.payments.p2pkh({
    pubkey: Buffer.from(keyPair.publicKey),
    network: DOGECOIN_NETWORK
  });

  if (!payment.address) {
    throw new Error("Could not generate the Dogecoin address.");
  }

  const salt = crypto.randomBytes(32);
  const encryptedKey = encryptWif(keyPair.toWIF(), password, salt);

  const keystore = {
    version: 1,
    coin: "Dogecoin",
    network: "mainnet",
    address: payment.address,
    crypto: encryptedKey
  };

  fs.writeFileSync(KEYSTORE_FILE, JSON.stringify(keystore, null, 2), {
    encoding: "utf8",
    flag: "wx",
    mode: 0o600
  });

  console.log("New Dogecoin signing keystore created.");
  console.log(`Dogecoin address: ${payment.address}`);
  console.log(`Keystore file: ${KEYSTORE_FILE}`);
  console.log("Private key and password were not displayed.");
}

main().catch((error) => {
  console.error(`Error: ${error.message}`);
  process.exitCode = 1;
});