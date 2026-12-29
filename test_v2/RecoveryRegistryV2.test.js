import { writeFileSync } from "node:fs";
import { expect } from "chai";
import { network } from "hardhat";

const { ethers } = await network.getOrCreate();
const zero = ethers.ZeroHash;
const digest = (hi, lo = 0, algorithm = 1) => [algorithm, ethers.toBeHex(hi, 32), ethers.toBeHex(lo, 32)];

describe("RecoveryRegistryV2", function () {
    let admin, guardian, writer, outsider, ledger, registry, factory;

    beforeEach(async function () {
        [admin, guardian, writer, outsider] = await ethers.getSigners();
        const ledgerFactory = await ethers.getContractFactory("ForensicLedgerV2", admin);
        ledger = await ledgerFactory.deploy(admin.address, guardian.address, 1, 1);
        await ledger.waitForDeployment();
        factory = await ethers.getContractFactory("RecoveryRegistryV2", admin);
        registry = await factory.deploy(await ledger.getAddress(), admin.address, guardian.address, 1, 1);
        await registry.waitForDeployment();
    });

    it("binds the companion and separates administrator, guardian and writers", async function () {
        expect(await registry.ledger()).to.equal(await ledger.getAddress());
        await expect(registry.connect(outsider).setWriter(writer.address, true)).to.be.revertedWithCustomError(registry, "AdminRequired");
        await expect(registry.setWriter(admin.address, true)).to.be.revertedWithCustomError(registry, "InvalidWriter");
        await expect(registry.setWriter(guardian.address, true)).to.be.revertedWithCustomError(registry, "InvalidWriter");
        await expect(registry.setWriter(writer.address, true)).to.emit(registry, "WriterStatusChanged").withArgs(writer.address, true);
        await expect(registry.setWriter(writer.address, true)).to.be.revertedWithCustomError(registry, "WriterStatusUnchanged");
        await expect(registry.connect(outsider).confirmRecovery(digest(1, 2), digest(3, 4)))
            .to.be.revertedWithCustomError(registry, "WriterRequired");
        await expect(registry.pause()).to.be.revertedWithCustomError(registry, "GuardianRequired");
        await expect(registry.connect(guardian).pause()).to.emit(registry, "Paused").withArgs(guardian.address);
        await expect(registry.connect(guardian).pause()).to.be.revertedWithCustomError(registry, "RegistryPaused");
        await expect(registry.connect(writer).confirmRecovery(digest(1, 2), digest(3, 4)))
            .to.be.revertedWithCustomError(registry, "RegistryPaused");
        await expect(registry.connect(guardian).unpause()).to.be.revertedWithCustomError(registry, "AdminRequired");
        await expect(registry.unpause()).to.emit(registry, "Unpaused").withArgs(admin.address);
        await expect(registry.unpause()).to.be.revertedWithCustomError(registry, "RegistryNotPaused");
        await registry.setWriter(writer.address, false);
        await expect(registry.connect(writer).confirmRecovery(digest(1, 2), digest(3, 4)))
            .to.be.revertedWithCustomError(registry, "WriterRequired");
        expect(await registry.recoveryConfirmation(digest(1, 2))).to.deep.equal([0n, zero, zero]);
        expect(await registry.queryFilter(registry.filters.RecoveryConfirmed())).to.have.length(0);
    });

    it("emits a receipt-bound event and preserves each full tagged identity", async function () {
        await registry.setWriter(writer.address, true);
        const sender = registry.connect(writer);
        const id = digest(12, 21), next = digest(12, 22), evidence = digest(3, 4), other = digest(5, 6);
        const receipt = await (await sender.confirmRecovery(id, evidence)).wait();
        expect(receipt.status).to.equal(1);
        const [event] = await registry.queryFilter(registry.filters.RecoveryConfirmed(id[1], writer.address),
                                                  receipt.blockNumber, receipt.blockNumber);
        expect(event.transactionHash).to.equal(receipt.hash);
        expect(event.args.recoveryId).to.deep.equal([1n, id[1], id[2]]);
        expect(event.args.evidence).to.deep.equal([1n, evidence[1], evidence[2]]);
        for (const conflicting of [evidence, other]) {
            await expect(sender.confirmRecovery(id, conflicting)).to.be.revertedWithCustomError(registry, "RecoveryAlreadyConfirmed");
        }
        await sender.confirmRecovery(next, other);
        expect(await registry.queryFilter(registry.filters.RecoveryConfirmed())).to.have.length(2);
        expect(await registry.recoveryConfirmation(id)).to.deep.equal([1n, evidence[1], evidence[2]]);
        expect(await registry.recoveryConfirmation(next)).to.deep.equal([1n, other[1], other[2]]);
        if (process.env.CF_V8_REGISTRY_RECEIPT) {
            writeFileSync(process.env.CF_V8_REGISTRY_RECEIPT, JSON.stringify({
                registry: await registry.getAddress(), ledger: await ledger.getAddress(),
                transactionHash: receipt.hash, blockHash: receipt.blockHash, blockNumber: receipt.blockNumber,
                receiptStatus: receipt.status, eventName: event.eventName, topics: event.topics, logData: event.data,
                confirmationsEmitted: 2, recoveryId: id, evidence,
            }, null, 2) + "\n");
        }
    });

    it("rejects configuration and input layout mismatches", async function () {
        await expect(factory.deploy(outsider.address, admin.address, guardian.address, 1, 1))
            .to.be.revertedWithCustomError(factory, "InvalidConfiguration");
        await expect(factory.deploy(await ledger.getAddress(), admin.address, admin.address, 1, 1))
            .to.be.revertedWithCustomError(factory, "InvalidConfiguration");
        await expect(factory.deploy(await ledger.getAddress(), admin.address, guardian.address, 0, 1))
            .to.be.revertedWithCustomError(factory, "InvalidConfiguration");
        const legacy = await factory.deploy(await ledger.getAddress(), admin.address, guardian.address, 2, 1);
        await legacy.setWriter(writer.address, true);
        const sender = legacy.connect(writer);
        const valid = digest(1, 0, 2);
        for (const invalid of [digest(0, 0, 2), digest(1, 2, 2), digest(1, 0, 1)]) {
            await expect(sender.confirmRecovery(invalid, digest(3, 4))).to.be.revertedWithCustomError(legacy, "InvalidDigest");
            await expect(legacy.recoveryConfirmation(invalid)).to.be.revertedWithCustomError(legacy, "InvalidDigest");
        }
        await expect(sender.confirmRecovery(valid, digest(3, 0, 2))).to.be.revertedWithCustomError(legacy, "InvalidDigest");
        await sender.confirmRecovery(valid, digest(0, 4));
        expect(await legacy.recoveryConfirmation(valid)).to.deep.equal([1n, zero, ethers.toBeHex(4, 32)]);
    });
});
