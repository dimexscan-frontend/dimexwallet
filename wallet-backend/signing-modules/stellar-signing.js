"use strict";

// Stellar (XLM) keystore + address + transaction signing.
// Creates an encrypted signing keystore once.
// Signs prepared transactions locally; does NOT broadcast.

const StellarSdk = require("@stellar/stellar-sdk");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const NETWORK_ID = "stellar";
const KEYSTORE_PATH = path.join(__dirname, "stellar-signing-keystore.json");

function askPassword(prompt) {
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

function encryptSecret(secret, password) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(password, salt, 32);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);

  const encrypted = Buffer.concat([
    cipher.update(secret, "utf8"),
    cipher.final()
  ]);

  return {
    version: 1,
    network: NETWORK_ID,
    salt: salt.toString("hex"),
    iv: iv.toString("hex"),
    authTag: cipher.getAuthTag().toString("hex"),
    encryptedSecret: encrypted.toString("hex")
  };
}

function decryptSecret(keystore, password) {
  if (keystore.network !== NETWORK_ID) {
    throw new Error("Keystore network is not Stellar");
  }

  const key = crypto.scryptSync(
    password,
    Buffer.from(keystore.salt, "hex"),
    32
  );

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(keystore.iv, "hex")
  );

  decipher.setAuthTag(Buffer.from(keystore.authTag, "hex"));

  return Buffer.concat([
    decipher.update(Buffer.from(keystore.encryptedSecret, "hex")),
    decipher.final()
  ]).toString("utf8");
}

function keypairFromSecret(secret) {
  return StellarSdk.Keypair.fromSecret(secret);
}

async function unlockOrCreateStellar(password) {
  let keypair;
  let created = false;

  if (fs.existsSync(KEYSTORE_PATH)) {
    const keystore = JSON.parse(
      fs.readFileSync(KEYSTORE_PATH, "utf8")
    );

    keypair = keypairFromSecret(decryptSecret(keystore, password));
  } else {
    keypair = StellarSdk.Keypair.random();

    const keystore = encryptSecret(keypair.secret(), password);

    fs.writeFileSync(
      KEYSTORE_PATH,
      JSON.stringify(keystore, null, 2),
      { flag: "wx", mode: 0o600 }
    );

    created = true;
  }

  return {
    keypair,
    created,
    address: keypair.publicKey()
  };
}

/**
 * Sign a prepared Stellar transaction using the encrypted keystore.
 * network: "PUBLIC" or "TESTNET".
 * This function does not submit the transaction.
 */
async function signXlm({
  transactionXdr,
  password,
  network = "PUBLIC"
}) {
  if (typeof transactionXdr !== "string" || !transactionXdr.trim()) {
    throw new Error("Stellar unsigned transaction XDR is missing");
  }

  if (typeof password !== "string" || !password) {
    throw new Error("Stellar keystore password is missing");
  }

  let networkPassphrase;

  if (network === "PUBLIC") {
    networkPassphrase = StellarSdk.Networks.PUBLIC;
  } else if (network === "TESTNET") {
    networkPassphrase = StellarSdk.Networks.TESTNET;
  } else {
    throw new Error("Unsupported Stellar network");
  }

  let keypair;
  let transaction;

  try {
    const keystore = JSON.parse(
      fs.readFileSync(KEYSTORE_PATH, "utf8")
    );

    keypair = keypairFromSecret(decryptSecret(keystore, password));

    transaction = StellarSdk.TransactionBuilder.fromXDR(
      transactionXdr.trim(),
      networkPassphrase
    );
  } catch {
    throw new Error("Could not unlock Stellar keystore or parse transaction XDR");
  }

  try {
    transaction.sign(keypair);
  } catch {
    throw new Error("Stellar transaction signing failed");
  }

  return {
    networkId: NETWORK_ID,
    signedTransactionXdr: transaction.toXDR(),
    status: "signed"
  };
}

async function main() {
  let password;

  if (fs.existsSync(KEYSTORE_PATH)) {
    password = await askPassword("Stellar keystore password: ");
  } else {
    password = await askPassword("Create Stellar keystore password: ");

    if (password.length < 12) {
      throw new Error("Password must contain at least 12 characters");
    }

    const repeatPassword = await askPassword(
      "Repeat Stellar keystore password: "
    );

    if (password !== repeatPassword) {
      throw new Error("Passwords do not match");
    }
  }

  const result = await unlockOrCreateStellar(password);

  console.log(
    result.created
      ? "New Stellar signing key created."
      : "Existing Stellar signing key unlocked."
  );

  console.log("Stellar address:", result.address);
  console.log("Keystore file:", KEYSTORE_PATH);
}

if (require.main === module) {
  main().catch((error) => {
    console.error("Stellar error:", error.message);
    process.exitCode = 1;
  });
}

module.exports = {
  unlockOrCreateStellar,
  signXlm
};

// Run in PowerShell:
// node "C:\DimeX-Admin\non-evm-signing\stellar-signing.js"