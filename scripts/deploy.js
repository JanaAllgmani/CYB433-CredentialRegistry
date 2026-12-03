const { ethers } = require("hardhat");

async function main() {
    const CredentialRegistry = await ethers.getContractFactory("CredentialRegistry");

    const registry = await CredentialRegistry.deploy();

    await registry.waitForDeployment();

    console.log("Contract address:", await registry.getAddress());
    console.log("Transaction hash:", registry.deploymentTransaction().hash);
}

main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});