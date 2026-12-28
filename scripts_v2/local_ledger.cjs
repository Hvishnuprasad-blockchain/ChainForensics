const { ContractFactory, JsonRpcProvider, Wallet, toQuantity, parseEther } = require('ethers');
const artifact = require('../artifacts/contracts/ForensicLedger.sol/ForensicLedger.json');

async function deploy() {
    const rpcUrl = process.argv[2];
    if (!/^http:\/\/127\.0\.0\.1:[0-9]+$/.test(rpcUrl ?? '')) {
        throw new Error('An isolated loopback Hardhat node is required');
    }
    const provider = new JsonRpcProvider(rpcUrl);
    try {
        const wallet = Wallet.createRandom().connect(provider);
        await provider.send('hardhat_setBalance', [wallet.address, toQuantity(parseEther('100'))]);
        const ledger = await new ContractFactory(artifact.abi, artifact.bytecode, wallet).deploy();
        await ledger.waitForDeployment();
        console.log(JSON.stringify({ address: await ledger.getAddress(), privateKey: wallet.privateKey }));
    } finally {
        provider.destroy();
    }
}

deploy().catch(() => {
    console.error('Could not deploy ForensicLedger to the isolated Hardhat node');
    process.exitCode = 1;
});
