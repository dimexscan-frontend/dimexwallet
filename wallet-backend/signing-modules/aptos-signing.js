"use strict";

// Aptos keystore + address + transaction signing.
// Creates an encrypted signing keystore once.
// Signs prepared transactions locally; does NOT broadcast.

const {
  Account,
  Aptos,
  AptosConfig,
  Ed25519PrivateKey,
  Network,
  PrivateKey,
  PrivateKeyVariants
} = require("@aptos-labs/ts-sdk");

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const readline = require("readline");

const NETWORK_ID = "aptos";
const KEYSTORE_PATH = path.join(__dirname, "aptos-signing-keystore.json");

function askPassword(prompt) {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });

  return new Promise((resolve) => {
    rl.question(prompt, (answer) => {
      rl.close();
      resolve(answer);
    });
  });
}

function encryptPrivateKey(privateKeyText, password) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(password, salt, 32);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);

  const encrypted = Buffer.concat([
    cipher.update(privateKeyText, "utf8"),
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

function decryptPrivateKey(keystore, password) {
  if (keystore.network !== NETWORK_ID) {
    throw new Error("Keystore network is not Aptos");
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
    decipher.update(Buffer.from(keystore.encryptedPrivateKey, "hex")),
    decipher.final()
  ]).toString("utf8");
}

function privateKeyFromText(privateKeyText) {
  const formatted = PrivateKey.formatPrivateKey(
    privateKeyText,
    PrivateKeyVariants.Ed25519
  );

  return new Ed25519PrivateKey(formatted);
}

async function unlockOrCreateAptos(password) {
  let privateKey;
  let account;
  let created = false;

  if (fs.existsSync(KEYSTORE_PATH)) {
    const keystore = JSON.parse(
      fs.readFileSync(KEYSTORE_PATH, "utf8")
    );

    privateKey = privateKeyFromText(
      decryptPrivateKey(keystore, password)
    );

    account = Account.fromPrivateKey({ privateKey });
  } else {
    account = Account.generate();
    privateKey = account.privateKey;

    const keystore = encryptPrivateKey(
      privateKey.toString(),
      password
    );

    fs.writeFileSync(
      KEYSTORE_PATH,
      JSON.stringify(keystore, null, 2),
      { flag: "wx", mode: 0o600 }
    );

    created = true;
  }

  return {
    account,
    privateKey,
    created,
    address: account.accountAddress.toString(),
    publicKey: account.publicKey.toString()
  };
}

/**
 * Sign a prepared Aptos transaction using the encrypted keystore.
 * Pass the keystore password at runtime.
 * Broadcasting is handled separately.
 */
async function signAptos({
  transaction,
  password
}) {
  if (!transaction || typeof transaction !== "object") {
    throw new Error("Aptos unsigned transaction is missing");
  }

  if (typeof password !== "string" || !password) {
    throw new Error("Aptos keystore password is missing");
  }

  let signer;

  try {
    const keystore = JSON.parse(
      fs.readFileSync(KEYSTORE_PATH, "utf8")
    );

    const privateKey = privateKeyFromText(
      decryptPrivateKey(keystore, password)
    );

    signer = Account.fromPrivateKey({ privateKey });
  } catch {
    throw new Error("Could not unlock Aptos keystore; check password and file");
  }

  const aptos = new Aptos(
    new AptosConfig({ network: Network.MAINNET })
  );

  let senderAuthenticator;

  try {
    senderAuthenticator = aptos.transaction.sign({
      signer,
      transaction
    });
  } catch {
    throw new Error("Aptos transaction signing failed");
  }

  if (!senderAuthenticator) {
    throw new Error("Aptos signature was not created");
  }

  return {
    networkId: NETWORK_ID,
    senderAuthenticator,
    status: "signed"
  };
}

async function main() {
  let password;

  if (fs.existsSync(KEYSTORE_PATH)) {
    password = await askPassword("Aptos keystore password: ");
  } else {
    password = await askPassword("Create Aptos keystore password: ");

    if (password.length < 12) {
      throw new Error("Password must contain at least 12 characters");
    }

    const repeatPassword = await askPassword(
      "Repeat Aptos keystore password: "
    );

    if (password !== repeatPassword) {
      throw new Error("Passwords do not match");
    }
  }

  const result = await unlockOrCreateAptos(password);

  console.log(
    result.created
      ? "New Aptos signing key created."
      : "Existing Aptos signing key unlocked."
  );

  console.log("Aptos address:", result.address);
  console.log("Aptos public key:", result.publicKey);
  console.log("Keystore file:", KEYSTORE_PATH);
}

if (require.main === module) {
  main().catch((error) => {
    console.error("Aptos error:", error.message);
    process.exitCode = 1;
  });
}

module.exports = {
  unlockOrCreateAptos,
  signAptos
};

// Run in PowerShell:
// node "C:\DimeX-Admin\non-evm-signing\aptos-signing.js"