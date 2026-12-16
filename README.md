# Academic Credentials Registry

CYB433 Blockchain Technologies project - Taibah University
Group G3 - Section F1

This project is a smart contract that lets universities issue and revoke degrees on the blockchain. Anyone can check if a degree is real. We only save a hash of the degree, not the student's personal data.

## Team Members

| Name | Student ID | Part |
| --- | --- | --- |
| Jana Talal Allgmani (Leader) | 4455326 | Setup and roles |
| Dalal Mohammed Alamri | 4451840 | Issuing |
| Nouf Abdullah Alsuhaimi | 4455538 | Revoke and verify |
| Layan Hajij Aljohani | 4455421 | Testing |
| Rana Sami Althagafi | 4456421 | Security audit |
| Rand Khalid Alshiha | 4456472 | Gas and deployment |

## Contract

- Network: Sepolia
- Address:  `0xfc5Da409154B8D0CbB7f7bf6d9ECB8077D88884a`
- Etherscan: [Verified contract on Sepolia](https://sepolia.etherscan.io/address/0xfc5Da409154B8D0CbB7f7bf6d9ECB8077D88884a#code)
## How to Run

1. Download the project:

```
git clone https://github.com/JanaAllgmani/CYB433-CredentialRegistry.git
cd CYB433-CredentialRegistry
```

2. Install the packages:

```
npm install
```

3. Run the tests:

```
npm test
```

4. Check the coverage:

```
npm run coverage
```

## Deploy

To deploy, make a `.env` file like `.env.example` and add your keys. Then run:

```
npx hardhat run scripts/deploy.js --network sepolia
```
