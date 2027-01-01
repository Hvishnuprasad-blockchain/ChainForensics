import { readFileSync, writeFileSync } from "node:fs";
import { expect } from "chai";
import { network } from "hardhat";

const { ethers } = await network.getOrCreate();
const ZERO = ethers.ZeroHash;
const GENESIS = [0, ZERO, ZERO];
const word = (number) => ethers.toBeHex(number, 32);
const ref = (algorithm, hi, lo = 0) => [algorithm, word(hi), word(lo)];
const gas = {};

async function measure(label, transaction) {
    const receipt = await (await transaction).wait();
    expect(receipt.status).to.equal(1);
    gas[label] = Number(receipt.gasUsed);
}

describe("ForensicLedgerV2", function () {
    let admin, guardian, writer, nextWriter, outsider, factory;

    before(async () => {
        [admin, guardian, writer, nextWriter, outsider] = await ethers.getSigners();
        factory = await ethers.getContractFactory("ForensicLedgerV2", admin);
    });

    after(() => {
        if (process.env.CF_V2_GAS_JSON) {
            writeFileSync(process.env.CF_V2_GAS_JSON, JSON.stringify(gas, null, 2) + "\n");
        }
    });

    async function deploy(eventAlgo = 1, batchAlgo = eventAlgo, authorize = true) {
        const ledger = await factory.deploy(admin.address, guardian.address, eventAlgo, batchAlgo);
        await ledger.waitForDeployment();
        if (authorize) await ledger.setWriter(writer.address, true);
        return ledger;
    }

    function anchor(ledger, digest, previous = GENESIS, signer = writer) {
        return ledger.connect(signer).anchorEvent(digest[1], digest[2], previous, digest[0]);
    }

    function batch(ledger, root, count, previous = GENESIS) {
        return ledger.connect(writer).anchorBatchRoot(root[1], root[2], count, root[0], previous);
    }

    function expectRef(actual, expected) {
        expect([...actual]).to.deep.equal([BigInt(expected[0]), ...expected.slice(1)]);
    }

    it("checks constructor policy and emits genesis configuration", async () => {
        const ledger = await deploy(1, 4, false);
        await expect(ledger.deploymentTransaction()).to.emit(ledger, "LedgerConfigured")
            .withArgs(admin.address, guardian.address, 1, 4);
        expectRef((await ledger.eventHead())[0], GENESIS);
        expectRef((await ledger.batchHead())[0], GENESIS);
        expect((await ledger.eventHead())[1]).to.equal(0n);
        expect((await ledger.batchHead())[2]).to.equal(0n);
        expect(await ledger.isWriter(writer.address)).to.equal(false);
        expect(await ledger.paused()).to.equal(false);
        for (const [first, second] of [[ethers.ZeroAddress, guardian.address], [admin.address, ethers.ZeroAddress],
            [admin.address, admin.address]]) {
            await expect(factory.deploy(first, second, 1, 1)).to.be.revertedWithCustomError(ledger, "InvalidRoleAddresses");
        }
        await expect(factory.deploy(admin.address, guardian.address, 0, 1))
            .to.be.revertedWithCustomError(ledger, "UnknownAlgorithm").withArgs(0);
        await expect(factory.deploy(admin.address, guardian.address, 1, 6))
            .to.be.revertedWithCustomError(ledger, "UnknownAlgorithm").withArgs(6);
    });

    it("separates roles, emits writer transitions and enforces pause", async () => {
        const ledger = await deploy(1, 1, false);
        const digest = ref(1, 1, 2);
        const root = ref(1, 3, 4);
        await expect(anchor(ledger, digest)).to.be.revertedWithCustomError(ledger, "WriterRequired");
        await expect(batch(ledger, root, 1)).to.be.revertedWithCustomError(ledger, "WriterRequired");
        await expect(ledger.connect(guardian).setWriter(writer.address, true))
            .to.be.revertedWithCustomError(ledger, "AdminRequired");
        for (const invalid of [ethers.ZeroAddress, admin.address, guardian.address]) {
            await expect(ledger.setWriter(invalid, true)).to.be.revertedWithCustomError(ledger, "InvalidWriter");
        }
        await expect(ledger.setWriter(writer.address, false)).to.be.revertedWithCustomError(ledger, "WriterStatusUnchanged");
        await expect(ledger.setWriter(writer.address, true)).to.emit(ledger, "WriterStatusChanged")
            .withArgs(writer.address, true);
        await expect(ledger.pause()).to.be.revertedWithCustomError(ledger, "GuardianRequired");
        await expect(ledger.connect(writer).pause()).to.be.revertedWithCustomError(ledger, "GuardianRequired");
        await expect(ledger.connect(guardian).unpause()).to.be.revertedWithCustomError(ledger, "AdminRequired");
        await expect(ledger.unpause()).to.be.revertedWithCustomError(ledger, "LedgerNotPaused");
        await expect(ledger.connect(guardian).pause()).to.emit(ledger, "Paused").withArgs(guardian.address);
        await expect(ledger.connect(guardian).pause()).to.be.revertedWithCustomError(ledger, "LedgerPaused");
        await expect(anchor(ledger, digest)).to.be.revertedWithCustomError(ledger, "LedgerPaused");
        await expect(batch(ledger, root, 1)).to.be.revertedWithCustomError(ledger, "LedgerPaused");
        await expect(ledger.connect(outsider).unpause()).to.be.revertedWithCustomError(ledger, "AdminRequired");
        await expect(ledger.setWriter(writer.address, false)).to.emit(ledger, "WriterStatusChanged")
            .withArgs(writer.address, false);
        await expect(ledger.setWriter(nextWriter.address, true)).to.emit(ledger, "WriterStatusChanged")
            .withArgs(nextWriter.address, true);
        await expect(ledger.unpause()).to.emit(ledger, "Unpaused").withArgs(admin.address);
        await expect(anchor(ledger, digest)).to.be.revertedWithCustomError(ledger, "WriterRequired");
        await expect(anchor(ledger, digest, GENESIS, nextWriter)).to.emit(ledger, "EventAnchored")
            .withArgs(1, nextWriter.address, digest, GENESIS);
    });

    it("compares full event and batch heads atomically and rejects duplicates", async () => {
        const ledger = await deploy();
        const first = ref(1, 9, 11);
        const second = ref(1, 9, 12);
        await expect(batch(ledger, first, 1)).to.be.revertedWithCustomError(ledger, "InvalidBatchSize").withArgs(1, 0);
        await expect(anchor(ledger, first)).to.emit(ledger, "EventAnchored").withArgs(1, writer.address, first, GENESIS);
        await expect(anchor(ledger, second, ref(1, 9, 99))).to.be.revertedWithCustomError(ledger, "StaleEventHead");
        await expect(anchor(ledger, second, ref(2, 9))).to.be.revertedWithCustomError(ledger, "StaleEventHead");
        await expect(anchor(ledger, second, first)).to.emit(ledger, "EventAnchored").withArgs(2, writer.address, second, first);
        await expect(anchor(ledger, ref(1, 9, 13), first)).to.be.revertedWithCustomError(ledger, "StaleEventHead");
        await expect(anchor(ledger, first, second)).to.be.revertedWithCustomError(ledger, "DuplicateEvent");
        expectRef((await ledger.eventHead())[0], second);
        expect((await ledger.eventHead())[1]).to.equal(2n);
        await expect(batch(ledger, first, 0)).to.be.revertedWithCustomError(ledger, "InvalidBatchSize").withArgs(0, 2);
        await expect(batch(ledger, first, 3)).to.be.revertedWithCustomError(ledger, "InvalidBatchSize").withArgs(3, 2);
        await expect(batch(ledger, first, 1)).to.emit(ledger, "BatchRootAnchored")
            .withArgs(1, writer.address, 1, 1, 1, first, GENESIS);
        await expect(batch(ledger, second, 1, ref(1, 9, 19))).to.be.revertedWithCustomError(ledger, "StaleBatchHead");
        await expect(batch(ledger, second, 1)).to.be.revertedWithCustomError(ledger, "StaleBatchHead");
        await expect(batch(ledger, first, 1, first)).to.be.revertedWithCustomError(ledger, "DuplicateBatchRoot");
        await expect(batch(ledger, second, 1, first)).to.emit(ledger, "BatchRootAnchored")
            .withArgs(2, writer.address, 2, 2, 1, second, first);
        expectRef((await ledger.batchHead())[0], second);
        expect([...(await ledger.batchHead())].slice(1)).to.deep.equal([2n, 2n]);
        await expect(anchor(ledger, ref(1, 0), second)).to.emit(ledger, "EventAnchored");
    });

    it("rejects unknown IDs, invalid layouts and mismatched stream policies", async () => {
        const ledger = await deploy(2, 4);
        await expect(anchor(ledger, ref(0, 0))).to.be.revertedWithCustomError(ledger, "UnknownAlgorithm").withArgs(0);
        await expect(anchor(ledger, ref(2, 1, 12))).to.be.revertedWithCustomError(ledger, "InvalidDigestLayout").withArgs(2);
        await expect(anchor(ledger, ref(2, 1), ref(0, 1))).to.be.revertedWithCustomError(ledger, "InvalidDigestLayout").withArgs(0);
        await expect(anchor(ledger, ref(2, 1), ref(0, 0, 1))).to.be.revertedWithCustomError(ledger, "InvalidDigestLayout").withArgs(0);
        await expect(anchor(ledger, ref(2, 1), ref(7, 0))).to.be.revertedWithCustomError(ledger, "UnknownAlgorithm").withArgs(7);
        await expect(anchor(ledger, ref(3, 1))).to.be.revertedWithCustomError(ledger, "AlgorithmMismatch").withArgs(2, 3);
        await anchor(ledger, ref(2, 1));
        await expect(batch(ledger, ref(4, 1, 1), 1)).to.be.revertedWithCustomError(ledger, "InvalidDigestLayout").withArgs(4);
        await expect(batch(ledger, ref(5, 1), 1)).to.be.revertedWithCustomError(ledger, "AlgorithmMismatch").withArgs(4, 5);
        await expect(batch(ledger, ref(255, 1), 1)).to.be.revertedWithCustomError(ledger, "UnknownAlgorithm").withArgs(255);
        await batch(ledger, ref(4, 1), 1);
        for (const algorithm of [3, 5]) {
            const other = await deploy(algorithm);
            const digest = ref(algorithm, 1);
            await anchor(other, digest);
            await batch(other, digest, 1);
            expectRef((await other.eventHead())[0], digest);
            expectRef((await other.batchHead())[0], digest);
        }
    });

    it("checks both sequence guards using local forced storage", async () => {
        const ledger = await deploy();
        const address = await ledger.getAddress();
        // Slot 4 packs event position, batch number, covered event position and pause state.
        await ethers.provider.send("hardhat_setStorageAt", [address, "0x4", word((1n << 63n) - 1n)]);
        await expect(anchor(ledger, ref(1, 1), ref(1, 0))).to.be.revertedWithCustomError(ledger, "EventSequenceLimit");
        await ethers.provider.send("hardhat_setStorageAt", [address, "0x4", word((((1n << 64n) - 1n) << 64n) | 1n)]);
        await expect(batch(ledger, ref(1, 1), 1, ref(1, 0))).to.be.revertedWithCustomError(ledger, "BatchSequenceLimit");
    });

    it("accepts Python native proofs including odd levels and historical roots", async () => {
        const vectors = JSON.parse(readFileSync(process.env.CF_V2_MERKLE_VECTORS, "utf8"));
        for (const algorithm of [2, 4]) {
            const ledger = await deploy(1, algorithm);
            let previousEvent = GENESIS;
            let previousBatch = GENESIS;
            let counter = 0;
            const trees = vectors.filter((vector) => vector.algorithm === algorithm);
            for (const tree of trees) {
                for (let index = 0; index < tree.proofs.length; index++) {
                    const event = ref(1, ++counter, counter + 1);
                    await anchor(ledger, event, previousEvent);
                    previousEvent = event;
                }
                const root = [algorithm, tree.root, ZERO];
                await batch(ledger, root, tree.proofs.length, previousBatch);
                previousBatch = root;
            }
            await ledger.connect(guardian).pause();
            for (const tree of trees) {
                const root = [algorithm, tree.root, ZERO];
                for (const proof of tree.proofs) {
                    expect(await ledger.verifyProof(proof.leaf, root, proof.index, proof.siblings)).to.equal(true);
                    expect(await ledger.verifyProof("0x6e756c6c", root, proof.index, proof.siblings)).to.equal(false);
                }
            }
            const tree = trees.find((item) => item.proofs.length === 9);
            const proof = tree.proofs[4];
            gas[algorithm === 2 ? "verifyProof.sha256" : "verifyProof.keccak256"] = Number(
                await ledger.verifyProof.estimateGas(proof.leaf, [algorithm, tree.root, ZERO], proof.index, proof.siblings),
            );
        }
    });

    it("rejects every malformed or unsupported proof class", async () => {
        const ledger = await deploy(1, 4);
        const event = ref(1, 53, 7);
        const root = ref(4, 1);
        await anchor(ledger, event);
        await anchor(ledger, ref(1, 54, 8), event);
        await batch(ledger, root, 2);
        await expect(ledger.verifyProof("0x", ref(8, 1), 0, [])).to.be.revertedWithCustomError(ledger, "UnknownAlgorithm");
        for (const algorithm of [1, 3, 5]) {
            await expect(ledger.verifyProof("0x", ref(algorithm, 1), 0, []))
                .to.be.revertedWithCustomError(ledger, "UnsupportedProofAlgorithm").withArgs(algorithm);
        }
        await expect(ledger.verifyProof("0x", ref(4, 1, 1), 0, [])).to.be.revertedWithCustomError(ledger, "InvalidDigestLayout");
        await expect(ledger.verifyProof("0x", ref(4, 2), 0, [])).to.be.revertedWithCustomError(ledger, "UnanchoredRoot");
        await expect(ledger.verifyProof("0x", root, 2, [])).to.be.revertedWithCustomError(ledger, "InvalidProofIndex");
        await expect(ledger.verifyProof("0x" + "00".repeat(1_048_577), root, 0, [], { gasLimit: 16_000_000 }))
            .to.be.revertedWithCustomError(ledger, "LeafTooLarge");
        for (const length of [0, 2, 65]) {
            await expect(ledger.verifyProof("0x", root, 0, Array(length).fill(ZERO)))
                .to.be.revertedWithCustomError(ledger, "InvalidProofLength");
        }
    });

    it("captures gas for ledger state transitions and head reads", async () => {
        for (const algorithm of [1, 2]) {
            const suffix = algorithm === 1 ? "512bit" : "256bit";
            const ledger = await deploy(algorithm, algorithm, false);
            const digest = ref(algorithm, 2, algorithm === 1 ? 3 : 0);
            const root = ref(algorithm, 8, algorithm === 1 ? 9 : 0);
            if (algorithm === 1) {
                await measure("deploy", ledger.deploymentTransaction());
                await measure("setWriter.grant", ledger.setWriter(writer.address, true));
                await measure("pause", ledger.connect(guardian).pause());
                await measure("unpause", ledger.unpause());
                gas.eventHead = Number(await ledger.eventHead.estimateGas());
                gas.batchHead = Number(await ledger.batchHead.estimateGas());
            } else {
                await ledger.setWriter(writer.address, true);
            }
            await measure("anchorEvent." + suffix, anchor(ledger, digest));
            await measure("anchorBatchRoot." + suffix, batch(ledger, root, 1));
            if (algorithm === 1) await measure("setWriter.revoke", ledger.setWriter(writer.address, false));
        }
    });
});
