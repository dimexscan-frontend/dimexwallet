"use strict";

// TON keystore + address + transaction signing.
// This file signs locally; it does NOT broadcast transactions.

const { TonClient, WalletContractV4, internal } = require("@ton/ton");
const { mnemonicNew, mnemonicToWalletKey } = require("@ton/crypto");

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const NETWORK_ID = "ton";
const KEYSTORE_PATH = path.join(__dirname, "ton-signing-keystore.json");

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

function encryptMnemonic(mnemonic, password) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(password, salt, 32);

  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);

  const encrypted = Buffer.concat([
    cipher.update(JSON.stringify(mnemonic), "utf8"),
    cipher.final()
  ]);

  return {
    version: 1,
    network: NETWORK_ID,
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
    authTag: cipher.getAuthTag().toString("hex"),
    encryptedMnemonic: encrypted.toString("hex")
  };
}

function decryptMnemonic(data, password) {
  if (data.network !== NETWORK_ID) {
    throw new Error("Keystore network is not TON");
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

  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(data.encryptedMnemonic, "hex")),
    decipher.final()
  ]).toString("utf8");

  const mnemonic = JSON.parse(decrypted);

  if (!Array.isArray(mnemonic) || mnemonic.length < 12) {
    throw new Error("Invalid TON keystore mnemonic");
  }

  return mnemonic;
}

function getAddress(keyPair) {
  const wallet = WalletContractV4.create({
    workchain: 0,
    publicKey: keyPair.publicKey
  });

  return wallet.address.toString();
}

async function unlockOrCreateTon(password) {
  let mnemonic;
  let created = false;

  if (fs.existsSync(KEYSTORE_PATH)) {
    const keystore = JSON.parse(
      fs.readFileSync(KEYSTORE_PATH, "utf8")
    );

    mnemonic = decryptMnemonic(keystore, password);
  } else {
    mnemonic = await mnemonicNew();

    const keystore = encryptMnemonic(mnemonic, password);

    fs.writeFileSync(
      KEYSTORE_PATH,
      JSON.stringify(keystore, null, 2),
      { mode: 0o600, flag: "wx" }
    );

    created = true;
  }

  const keyPair = await mnemonicToWalletKey(mnemonic);

  return {
    keyPair,
    created,
    networkId: NETWORK_ID,
    address: getAddress(keyPair)
  };
}

/**
 * Sign a prepared TON transfer using the encrypted keystore.
 * The password unlocks the local keystore.
 * This function does not broadcast the transaction.
 */
async function signTon({
  destination,
  amountNano,
  rpcEndpoint,
  password
}) {
  if (typeof destination !== "string" || !destination.trim()) {
    throw new Error("TON recipient address is missing");
  }

  if (
    typeof amountNano !== "string" ||
    !/^[1-9]\d*$/.test(amountNano)
  ) {
    throw new Error("TON amount must be a positive nanotons string");
  }

  if (typeof rpcEndpoint !== "string" || !rpcEndpoint.trim()) {
    throw new Error("TON RPC endpoint is missing");
  }

  if (typeof password !== "string" || !password) {
    throw new Error("TON keystore password is missing");
  }

  const keystore = JSON.parse(
    fs.readFileSync(KEYSTORE_PATH, "utf8")
  );

  const mnemonic = decryptMnemonic(keystore, password);
  const keyPair = await mnemonicToWalletKey(mnemonic);

  const client = new TonClient({
    endpoint: rpcEndpoint.trim()
  });

  const wallet = WalletContractV4.create({
    workchain: 0,
    publicKey: keyPair.publicKey
  });

  const walletContract = client.open(wallet);

  let seqno;

  try {
    seqno = await walletContract.getSeqno();
  } catch {
    throw new Error("Could not read TON wallet sequence number");
  }

  let signedMessage;

  try {
    signedMessage = await walletContract.createTransfer({
      seqno,
      secretKey: keyPair.secretKey,
      messages: [
        internal({
          to: destination.trim(),
          value: BigInt(amountNano)
        })
      ]
    });
  } catch {
    throw new Error("TON transfer signing failed");
  }

  return {
    networkId: NETWORK_ID,
    address: getAddress(keyPair),
    signedTransactionBase64: signedMessage.toBoc().toString("base64"),
    seqno,
    status: "signed"
  };
}

async function main() {
  let password;

  if (fs.existsSync(KEYSTORE_PATH)) {
    password = await askHiddenPassword("TON keystore password: ");
  } else {
    password = await askHiddenPassword(
      "Create TON keystore password: "
    );

    if (password.length < 12) {
      throw new Error("Password must contain at least 12 characters");
    }

    const repeatPassword = await askHiddenPassword(
      "Repeat TON keystore password: "
    );

    if (password !== repeatPassword) {
      throw new Error("Passwords do not match");
    }
  }

  const wallet = await unlockOrCreateTon(password);

  console.log(
    wallet.created
      ? "New TON signing key created."
      : "Existing TON signing key unlocked."
  );

  console.log("TON address:", wallet.address);
  console.log("Keystore file:", KEYSTORE_PATH);
}

if (require.main === module) {
  main().catch((error) => {
    console.error("TON error:", error.message);
    process.exitCode = 1;
  });
}

module.exports = {
  unlockOrCreateTon,
  signTon
};