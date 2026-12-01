const { Wallet } = require("ethers");
const fs = require("fs");
const path = require("path");

function readHidden(prompt) {
  return new Promise((resolve, reject) => {
    const input = process.stdin;
    if (!input.isTTY || typeof input.setRawMode !== "function") {
      reject(new Error("Run this from an interactive Windows Command Prompt."));
      return;
    }

    process.stdout.write(prompt);
    let value = "";

    input.setRawMode(true);
    input.resume();
    input.setEncoding("utf8");

    function onData(ch) {
      if (ch === "\u0003") {
        cleanup();
        reject(new Error("Cancelled."));
      } else if (ch === "\r" || ch === "\n") {
        cleanup();
        process.stdout.write("\n");
        resolve(value);
      } else if (ch === "\u0008" || ch === "\u007f") {
        value = value.slice(0, -1);
      } else {
        value += ch;
      }
    }

    function cleanup() {
      input.removeListener("data", onData);
      input.setRawMode(false);
      input.pause();
    }

    input.on("data", onData);
  });
}

async function main() {
  const password = await readHidden("Keystore password (12+ characters): ");
  if (password.length < 12) throw new Error("Use at least 12 characters.");

  const confirm = await readHidden("Re-enter password: ");
  if (password !== confirm) throw new Error("Passwords do not match.");

  const wallet = Wallet.createRandom();
  const encrypted = await wallet.encrypt(password);
  const filePath = path.join(__dirname, "signing-wallet-keystore.json");

  fs.writeFileSync(filePath, encrypted, { flag: "wx" });

  console.log("Signing wallet created.");
  console.log("Address:", wallet.address);
  console.log("Encrypted keystore:", filePath);
  console.log("Private key and recovery phrase were not printed.");
}

main().catch((err) => {
  console.error(err.message);
  process.exitCode = 1;
});