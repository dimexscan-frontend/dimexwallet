"use strict";

// Cosmos (ATOM) signing keystore generator.
// Creates a new wallet, encrypts its mnemonic, and prints the address.
// Password input is hidden. The recovery mnemonic is never displayed.

const fs = require("fs");
const path = require("path");
const { DirectSecp256k1HdWallet } = require("@cosmjs/proto-signing");

const KEYSTORE_PATH = path.join(__dirname, "cosmos-signing-keystore.json");

function readHiddenPassword(promptText) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
      reject(new Error("Run this script in an interactive terminal"));
      return;
    }

    const stdin = process.stdin;
    let password = "";

    process.stdout.write(promptText);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");

    function cleanup() {
      stdin.removeListener("data", onData);
      stdin.setRawMode(false);
      stdin.pause();
      process.stdout.write("\n");
    }

    function onData(key) {
      if (key === "\u0003") {
        cleanup();
        reject(new Error("Cancelled"));
        return;
      }

      if (key === "\r" || key === "\n") {
        cleanup();
        resolve(password);
        return;
      }

      if (key === "\u007f" || key === "\b") {
        password = password.slice(0, -1);
        return;
      }

      if (key >= " " && key !== "\u007f") {
        password += key;
      }
    }

    stdin.on("data", onData);
  });
}

async function main() {
  if (fs.existsSync(KEYSTORE_PATH)) {
    throw new Error(
      "Cosmos keystore already exists. It was not overwritten."
    );
  }

  const password = await readHiddenPassword("Create Cosmos keystore password: ");

  if (password.length < 12) {
    throw new Error("Use a password with at least 12 characters");
  }

  const repeatPassword = await readHiddenPassword("Repeat Cosmos keystore password: ");

  if (password !== repeatPassword) {
    throw new Error("Passwords do not match");
  }

  // Generate a new Cosmos wallet.
  const wallet = await DirectSecp256k1HdWallet.generate(24, {
    prefix: "cosmos"
  });

  const accounts = await wallet.getAccounts();

  if (!accounts.length || !accounts[0].address) {
    throw new Error("Could not derive Cosmos wallet address");
  }

  // Encrypt the wallet mnemonic with the confirmed password.
  const encryptedKeystore = await wallet.serialize(password);

  // Create the file exclusively; never overwrite an existing keystore.
  fs.writeFileSync(KEYSTORE_PATH, encryptedKeystore, {
    encoding: "utf8",
    flag: "wx",
    mode: 0o600
  });

  console.log("New Cosmos signing keystore created.");
  console.log("Cosmos address:", accounts[0].address);
  console.log("Keystore file:", KEYSTORE_PATH);
}

main().catch((error) => {
  console.error("Cosmos keystore error:", error.message);
  process.exitCode = 1;
});